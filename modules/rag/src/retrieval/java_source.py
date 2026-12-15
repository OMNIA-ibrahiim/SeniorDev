"""Parse Java files with tree-sitter: methods, their line ranges, and the calls they make."""
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

import tree_sitter_java as _tsj
from tree_sitter import Language, Parser

_PARSER = Parser(Language(_tsj.language()))
_METHOD_TYPES = ("method_declaration", "constructor_declaration")


@dataclass
class JavaMethod:
    file_path: str        # relative to repo root, '/' separators
    class_name: str
    name: str
    start_line: int       # 1-based, inclusive
    end_line: int
    source: str
    calls: List[str] = field(default_factory=list)   # simple names of invoked methods

    @property
    def qualified(self) -> str:
        return f"{self.class_name}.{self.name}" if self.class_name else self.name


def _calls_in(node, out: List[str]):
    if node.type == "method_invocation":
        n = node.child_by_field_name("name")
        if n is not None:
            out.append(n.text.decode())
    elif node.type == "object_creation_expression":
        t = node.child_by_field_name("type")
        if t is not None:
            out.append(t.text.decode().split("<")[0])
    for c in node.children:
        _calls_in(c, out)


def parse_file(abs_path: Path, rel_path: str) -> List[JavaMethod]:
    try:
        data = abs_path.read_bytes()
    except OSError:
        return []
    tree = _PARSER.parse(data)
    methods: List[JavaMethod] = []

    def visit(node, cls: str):
        if node.type in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
            n = node.child_by_field_name("name")
            cls = n.text.decode() if n is not None else cls
        if node.type in _METHOD_TYPES:
            n = node.child_by_field_name("name")
            calls: List[str] = []
            body = node.child_by_field_name("body")
            if body is not None:
                _calls_in(body, calls)
            methods.append(JavaMethod(
                file_path=rel_path, class_name=cls, name=n.text.decode() if n is not None else "?",
                start_line=node.start_point[0] + 1, end_line=node.end_point[0] + 1,
                source=node.text.decode(errors="replace"), calls=calls))
        for c in node.children:
            visit(c, cls)

    visit(tree.root_node, "")
    return methods


def index_repo(root: Path) -> Dict[str, List[JavaMethod]]:
    """All Java methods under root, keyed by relative file path."""
    out: Dict[str, List[JavaMethod]] = {}
    for p in sorted(root.rglob("*.java")):
        if any(part in (".git", "target", "build", "node_modules") for part in p.parts):
            continue
        rel = p.relative_to(root).as_posix()
        out[rel] = parse_file(p, rel)
    return out
