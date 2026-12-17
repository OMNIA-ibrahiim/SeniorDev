"""Extract method/constructor ranges from Java source.

Two interchangeable extractors:
  * TreeSitterJavaExtractor - primary (accurate, what the proposal specifies).
  * BraceJavaExtractor      - dependency-free fallback (comment/string-aware brace matching).

Both return 1-based, inclusive line ranges. Annotations/modifiers are part of
the method range (like tree-sitter), Javadoc comments are not.
"""
from __future__ import annotations

import logging
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class JavaMethod:
    name: str
    qualified_name: str              # com.app.Outer.Inner.method
    class_name: Optional[str]        # innermost enclosing type
    signature: str                   # findUser(String name)
    param_types: Tuple[str, ...]     # ("String",)
    start_line: int
    end_line: int
    loops: Tuple[dict, ...] = ()
    method_calls: Tuple[dict, ...] = ()
    param_names: Tuple[str, ...] = ()
    start_byte: int = 0
    source: Optional[str] = None
    conditions: Tuple[dict, ...] = ()

    @property
    def key(self) -> str:
        """Identity used to match a method between the old and new file."""
        return f"{self.qualified_name}({','.join(self.param_types)})"


@dataclass
class ExtractResult:
    methods: List[JavaMethod] = field(default_factory=list)
    parse_error: Optional[str] = None


def norm_type(t: str) -> str:
    return re.sub(r"\s+", "", t)


# --------------------------------------------------------------------------- #
# tree-sitter extractor
# --------------------------------------------------------------------------- #
_TYPE_NODES = {
    "class_declaration", "interface_declaration", "enum_declaration",
    "record_declaration", "annotation_type_declaration",
}
_METHOD_NODES = {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}

_LOOP_TYPES = {
    "for_statement",
    "enhanced_for_statement",
    "while_statement",
    "do_statement",
}
class TreeSitterJavaExtractor:
    def __init__(self) -> None:
        import tree_sitter_java as tsjava          # noqa: WPS433 (optional dependency)
        from tree_sitter import Language, Parser

        language = Language(tsjava.language())
        try:
            self._parser = Parser(language)        # py-tree-sitter >= 0.22
        except TypeError:                          # older API
            self._parser = Parser()
            self._parser.language = language

    @staticmethod
    def _text(node, data: bytes) -> str:
        return data[node.start_byte:node.end_byte].decode("utf-8", "replace") if node else ""

    def extract(self, source: str) -> ExtractResult:
        data = source.encode("utf-8")
        root = self._parser.parse(data).root_node
        return self.extract_tree(root, data)

    def extract_tree(self, root, data: bytes) -> ExtractResult:
        """Extract from an existing tree, shared with the metadata entry point."""
        package = ""
        for child in root.children:
            if child.type == "package_declaration":
                for c in child.named_children:
                    if c.type in ("scoped_identifier", "identifier"):
                        package = self._text(c, data)
        methods: List[JavaMethod] = []
        self._walk(root, data, package, [], methods, {})
        err = "syntax errors detected; results may be partial" if root.has_error else None
        return ExtractResult(methods, err)

    def _walk(self, node, data, package, scope, out, anonymous_counts) -> None:
        for child in node.children:
            t = child.type
            if t in _TYPE_NODES:
                name = self._text(child.child_by_field_name("name"), data)
                self._walk(child, data, package, scope + [name], out, anonymous_counts)
            elif t in _METHOD_NODES:
                out.append(self._method(child, data, package, scope))
                # Local classes in separate methods must have distinct identities.
                method_scope = f"<local:{out[-1].name}({','.join(out[-1].param_types)})>"
                self._walk(child, data, package, scope + [method_scope], out, anonymous_counts)
            elif t == "object_creation_expression" and any(c.type == "class_body" for c in child.children):
                scope_key = tuple(scope)
                number = anonymous_counts.get(scope_key, 0) + 1
                anonymous_counts[scope_key] = number
                self._walk(child, data, package, scope + [f"<anonymous#{number}>"], out, anonymous_counts)
            elif t == "enum_constant" and any(c.type == "class_body" for c in child.children):
                name = self._text(child.child_by_field_name("name"), data)
                self._walk(child, data, package, scope + [f"<enum:{name}>"], out, anonymous_counts)
            else:
                self._walk(child, data, package, scope, out, anonymous_counts)

    def _method(self, node, data, package, scope) -> JavaMethod:
        name = self._text(node.child_by_field_name("name"), data)
        types: List[str] = []
        texts: List[str] = []
        names: List[str] = []
        params = node.child_by_field_name("parameters")
        if node.type == "compact_constructor_declaration":
            parent = node.parent
            while parent is not None and parent.type != "record_declaration":
                parent = parent.parent
            if parent is not None:
                params = parent.child_by_field_name("parameters")
        if params is not None:
            for p in params.named_children:
                if p.type == "formal_parameter":
                    ptype = norm_type(self._text(p.child_by_field_name("type"), data))
                    ptype += norm_type(self._text(p.child_by_field_name("dimensions"), data))
                    pname = self._text(p.child_by_field_name("name"), data)
                elif p.type == "spread_parameter":
                    ptype, pname = "", ""
                    for c in p.named_children:
                        if c.type == "variable_declarator":
                            pname = self._text(c.child_by_field_name("name"), data)
                        elif c.type not in ("modifiers", "annotation", "marker_annotation") and not ptype:
                            ptype = norm_type(self._text(c, data)) + "..."
                else:
                    continue
                types.append(ptype)
                names.append(pname)
                texts.append(f"{ptype} {pname}".strip())
        class_name = scope[-1] if scope else None
        qualified = ".".join([x for x in [package, *scope, name] if x])
        loops = []
        method_calls = []
        conditions = []

        def collect_details(subnode, loop_depth=0):
            if subnode != node and (subnode.type in _METHOD_NODES | _TYPE_NODES
                                    or subnode.type in {"class_body", "lambda_expression"}):
                return
            current_depth = loop_depth

            if subnode.type in _LOOP_TYPES:
                current_depth += 1
                loops.append({
                    "type": subnode.type,
                    "start_line": subnode.start_point[0] + 1,
                    "end_line": subnode.end_point[0] + 1,
                    "nesting_depth": current_depth,
                })
            if subnode.type in {"if_statement", "switch_expression", "switch_statement", "ternary_expression"}:
                conditions.append({"type": subnode.type,
                                   "start_line": subnode.start_point[0] + 1,
                                   "end_line": subnode.end_point[0] + 1})

            if subnode.type == "method_invocation":
                call_name = subnode.child_by_field_name("name")

                if call_name is not None:
                    method_calls.append({
                        "name": self._text(call_name, data),
                        "start_line": subnode.start_point[0] + 1,
                        "end_line": subnode.end_point[0] + 1,
                        "loop_depth_at_call": current_depth,
                    })

            for child in subnode.children:
                collect_details(child, current_depth)

        collect_details(node)
        return JavaMethod(
            name=name, qualified_name=qualified, class_name=class_name,
            signature=f"{name}({', '.join(texts)})", param_types=tuple(types),
            start_line=node.start_point[0] + 1, end_line=node.end_point[0] + 1,
            loops=tuple(loops),
            method_calls=tuple(method_calls),
            param_names=tuple(names), start_byte=node.start_byte,
            source=self._text(node, data),
            conditions=tuple(conditions),
        )


# --------------------------------------------------------------------------- #
# dependency-free fallback extractor
# --------------------------------------------------------------------------- #
_NOT_METHOD_NAMES = {"if", "for", "while", "switch", "catch", "synchronized", "try", "else", "do", "return", "new"}
_CLASS_RE = re.compile(r"(?<![\w.$])(?:class|interface|enum)\s+(\w+)|(?<![\w.$])record\s+(\w+)\s*[(<]")
_ANON_RE = re.compile(r"\bnew\s+[\w.<>?,\s]+\(.*\)\s*$", re.S)
_METHOD_RE = re.compile(r"(\w+)\s*\(((?:[^()]|\([^()]*\))*)\)\s*(?:throws\s+[^{;]+)?$", re.S)


def _mask(src: str) -> str:
    """Blank out comments / strings / chars (keeping newlines and offsets)."""
    out: List[str] = []
    i, n = 0, len(src)

    def blank(span: str) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in span)

    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            j = n if j == -1 else j
        elif c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
        elif src.startswith('"""', i):
            j = src.find('"""', i + 3)
            j = n if j == -1 else j + 3
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j, n)
            if j < n and src[j] == c:
                j += 1
        else:
            out.append(c)
            i += 1
            continue
        out.append(blank(src[i:j]))
        i = j
    return "".join(out)


def _split_params(s: str) -> List[str]:
    parts, depth, cur = [], 0, []
    for ch in s:
        if ch in "<(":
            depth += 1
        elif ch in ">)":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _parse_params(s: str) -> Tuple[List[str], List[str]]:
    types, texts = [], []
    for p in _split_params(s):
        p = re.sub(r"@\w+(?:\([^)]*\))?\s*", "", p)
        p = re.sub(r"\bfinal\s+", "", p).strip()
        m = re.match(r"^(.*\S)\s+(\w+)\s*((?:\[\s*\]\s*)*)$", p, re.S)
        if not m:
            continue
        ptype = norm_type(m.group(1)) + norm_type(m.group(3))
        types.append(ptype)
        texts.append(f"{ptype} {m.group(2)}")
    return types, texts


class BraceJavaExtractor:
    """Good enough for well-formed code; used when tree-sitter is unavailable."""

    def extract(self, source: str) -> ExtractResult:
        src = source.replace("\r\n", "\n")
        clean = _mask(src)
        line_starts = [0] + [m.end() for m in re.finditer("\n", clean)]

        def line_of(off: int) -> int:
            return bisect_right(line_starts, off)

        pm = re.search(r"^\s*package\s+([\w.]+)\s*;", clean, re.M)
        package = pm.group(1) if pm else ""

        stack: List[tuple] = []     # (kind, name, start_line, params)
        methods: List[JavaMethod] = []
        header_start = 0
        for idx, ch in enumerate(clean):
            if ch == "{":
                header = clean[header_start:idx]
                h = header.strip()
                start_off = header_start + (len(header) - len(header.lstrip()))
                top = stack[-1][0] if stack else None
                entry: tuple
                m_cls = _CLASS_RE.search(h)
                if "->" in h:
                    entry = ("other", "", 0, None)
                elif _ANON_RE.search(h):
                    entry = ("type", "<anonymous>", 0, None)
                elif m_cls:
                    entry = ("type", m_cls.group(1) or m_cls.group(2), 0, None)
                else:
                    m = _METHOD_RE.search(h) if top == "type" else None
                    if m and m.group(1) not in _NOT_METHOD_NAMES:
                        entry = ("method", m.group(1), line_of(start_off), m.group(2))
                    else:
                        entry = ("other", "", 0, None)
                stack.append(entry)
                header_start = idx + 1
            elif ch == "}":
                if stack:
                    kind, name, start_line, params = stack.pop()
                    if kind == "method":
                        scope = [s[1] for s in stack if s[0] == "type"]
                        types, texts = _parse_params(params)
                        methods.append(JavaMethod(
                            name=name,
                            qualified_name=".".join([x for x in [package, *scope, name] if x]),
                            class_name=scope[-1] if scope else None,
                            signature=f"{name}({', '.join(texts)})",
                            param_types=tuple(types),
                            start_line=start_line, end_line=line_of(idx),
                        ))
                header_start = idx + 1
            elif ch == ";":
                header_start = idx + 1
        err = "unbalanced braces; results may be partial" if stack else None
        methods.sort(key=lambda m: m.start_line)
        return ExtractResult(methods, err)


def get_default_extractor():
    try:
        return TreeSitterJavaExtractor()
    except Exception as exc:  # ImportError, binding/ABI mismatch, ...
        log.warning("tree-sitter-java unavailable (%s); using brace-matching fallback", exc)
        return BraceJavaExtractor()
