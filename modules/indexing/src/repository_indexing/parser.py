"""Diff Parser: PR diff -> changed files -> changed functions."""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from typing import Callable, Dict, List, Optional, Tuple

from .git_source import FileTooLarge, GitError, GitRepo
from .java_functions import JavaMethod, get_default_extractor
from .models import (ChangedFile, ChangedFunction, DiffResult, Hunk, LineRange,
                     NonFunctionChange, PRInfo, Summary)
from .unified_diff import FileDiff, parse_unified_diff

ReadFn = Callable[[str], Optional[str]]

_BUILD_DIRS = {"target", "build", "out", "node_modules", ".gradle", ".idea"}
_GENERATED_MARKERS = ("/generated/", "/generated-sources/", "/generated-test-sources/")


# --------------------------------------------------------------------------- #
# file-level helpers
# --------------------------------------------------------------------------- #
def _language_of(path: str) -> Optional[str]:
    return "java" if path.endswith(".java") else None


def _is_test(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return ("/src/test/" in "/" + path
            or bool(re.search(r"(Tests?|IT|TestCase)\.java$", name))
            or name.startswith("Test"))


def _skip_reason(fd: FileDiff, path: str, language: Optional[str]) -> Optional[str]:
    parts = path.split("/")
    if fd.is_binary:
        return "binary"
    if any(p in _BUILD_DIRS for p in parts[:-1]):
        return "excluded-directory"
    if any(m in "/" + path for m in _GENERATED_MARKERS):
        return "generated"
    if language != "java":
        return "non-java"
    return None


def _slice(sorted_lines: List[int], start: int, end: int) -> List[int]:
    return sorted_lines[bisect_left(sorted_lines, start): bisect_right(sorted_lines, end)]


def _keyed(methods: List[JavaMethod]) -> Dict[str, JavaMethod]:
    """Key methods by qualified name + parameter types; disambiguate duplicates (#2, #3...)."""
    out: Dict[str, JavaMethod] = {}
    for m in methods:
        key, n = m.key, 1
        while key in out:
            n += 1
            key = f"{m.key}#{n}"
        out[key] = m
    return out


_JAVA_TOKENS = re.compile(
    r'(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|'
    r'(?P<space>\s+)|'
    r'(?P<literal>"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|'
    r'(?P<token>[\w$]+|>>>=|>>>|>>=|<<=|>>|<<|==|!=|<=|>=|&&|\|\||'
    r'\+\+|--|->|::|[+*/%&|^=-]=|[^\s])'
)


def _code_tokens(source: str) -> list:
    """Compare Java tokens, preserving whitespace in literals and token boundaries."""
    return [m.group() for m in _JAVA_TOKENS.finditer(source)
            if m.lastgroup not in {"comment", "space"}]


def _method_source(source, method):
    if source is None or method is None:
        return None
    if method.source is not None:
        return method.source
    return "\n".join(source.splitlines()[method.start_line - 1:method.end_line])


def _categorize(text: str) -> Optional[str]:
    s = text.strip()
    if not s:
        return None                      # blank lines are noise
    if s.startswith(("//", "/*", "*")):
        return "comment"
    if s.startswith("import "):
        return "import"
    if s.startswith("package "):
        return "package"
    if s.startswith("@"):
        return "annotation"
    return "class_level"


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
class DiffParser:
    def __init__(self, extractor=None, max_files: int = 300, max_file_bytes: int = 1_000_000) -> None:
        self.extractor = extractor or get_default_extractor()
        if max_files <= 0 or max_file_bytes <= 0:
            raise ValueError("max_files and max_file_bytes must be positive")
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes

    # -- public API ---------------------------------------------------------
    def parse_repo(self, repo_path: str, base_sha: str, head_sha: str, *,
                   repo: Optional[str] = None, number: Optional[int] = None,
                   title: Optional[str] = None) -> DiffResult:
        git = GitRepo(repo_path)
        base, head = git.resolve(base_sha), git.resolve(head_sha)
        # A PR diff is "merge-base..head", so old-file contents must come from the merge base.
        merge_base = git.merge_base(base, head)
        if merge_base is None:
            raise GitError("base and head have no merge base; fetch sufficient history")
        pr = PRInfo(base_sha=base, head_sha=head, merge_base_sha=merge_base,
                    repo=repo, number=number, title=title)
        return self.parse(
            git.diff(merge_base, head),
            read_old=lambda p: git.read_file(merge_base, p, self.max_file_bytes),
            read_new=lambda p: git.read_file(head, p, self.max_file_bytes),
            pr=pr,
        )

    def parse(self, diff_text: str, read_old: ReadFn, read_new: ReadFn,
              pr: Optional[PRInfo] = None) -> DiffResult:
        file_diffs = parse_unified_diff(diff_text)
        truncated = len(file_diffs) > self.max_files
        file_diffs = file_diffs[: self.max_files]
        files = []
        for fd in file_diffs:
            try:
                files.append(self._build_file(fd, read_old, read_new))
            except Exception as exc:
                path = fd.new_path or fd.old_path or "<unknown>"
                files.append(ChangedFile(
                    path=path, old_path=fd.old_path, status=fd.status,
                    language=_language_of(path), is_test=_is_test(path),
                    additions=fd.additions, deletions=fd.deletions,
                    parse_error=f"{type(exc).__name__}: {exc}",
                ))
        summary = Summary(
            files_changed=len(files),
            analyzed_files=sum(f.analyzed for f in files),
            additions=sum(f.additions for f in files),
            deletions=sum(f.deletions for f in files),
            functions_changed=sum(len(f.changed_functions) for f in files),
            truncated=truncated or any(f.skip_reason == "too-large" for f in files),
        )
        return DiffResult(pr=pr or PRInfo(base_sha="", head_sha=""), summary=summary, files=files)

    # -- per file -----------------------------------------------------------
    def _build_file(self, fd: FileDiff, read_old: ReadFn, read_new: ReadFn) -> ChangedFile:
        path = fd.new_path or fd.old_path or "<unknown>"
        f = ChangedFile(
            path=path, old_path=fd.old_path, status=fd.status,
            language=_language_of(path), is_test=_is_test(path),
            additions=fd.additions, deletions=fd.deletions,
            hunks=[
                Hunk(h.old_start, h.old_lines, h.new_start, h.new_lines,
                     added_lines=[l.new_no for l in h.lines if l.kind == "+"],
                     removed_lines=[l.old_no for l in h.lines if l.kind == "-"])
                for h in fd.hunks
            ],
        )
        reason = _skip_reason(fd, path, f.language)
        if reason:
            f.skip_reason = reason
            return f
        if not fd.hunks:                      # pure rename / mode change
            f.analyzed = True
            return f

        try:
            new_src = read_new(fd.new_path) if fd.new_path else None
            old_src = read_old(fd.old_path) if fd.old_path else None
        except FileTooLarge:
            f.skip_reason = "too-large"
            return f
        if fd.new_path and new_src is None:
            f.parse_error = "could not read head version of file"
        elif fd.old_path and old_src is None:
            f.parse_error = "could not read base version of file"
        if f.parse_error:
            return f
        if any(s is not None and len(s.encode("utf-8")) > self.max_file_bytes for s in (new_src, old_src)):
            f.skip_reason = "too-large"
            return f
        f.analyzed = True
        f.analysis_backend = type(self.extractor).__name__

        try:
            new_methods, err_new = self._extract(new_src)
            old_methods, err_old = self._extract(old_src)
        except Exception as exc:
            f.analyzed = False
            f.parse_error = f"{type(exc).__name__}: {exc}"
            return f
        f.parse_error = f.parse_error or (f"head: {err_new}" if err_new else None) \
            or (f"base: {err_old}" if err_old else None)

        # line bookkeeping
        added = sorted(l.new_no for h in fd.hunks for l in h.lines if l.kind == "+")
        removed = sorted(l.old_no for h in fd.hunks for l in h.lines if l.kind == "-")
        new_text = {l.new_no: l.text for h in fd.hunks for l in h.lines if l.kind == "+"}
        old_text = {l.old_no: l.text for h in fd.hunks for l in h.lines if l.kind == "-"}

        new_map, old_map = _keyed(new_methods), _keyed(old_methods)
        covered_add, covered_rem = set(), set()
        changes: List[ChangedFunction] = []

        for key, nm in new_map.items():
            a = _slice(added, nm.start_line, nm.end_line)
            om = old_map.get(key)
            r = _slice(removed, om.start_line, om.end_line) if om else []
            if om is None:
                if not a:
                    continue
                ctype = "added"
            else:
                if not a and not r:
                    continue
                ctype = "modified"
            covered_add.update(a)
            covered_rem.update(r)
            old_body = _method_source(old_src, om)
            new_body = _method_source(new_src, nm)
            trivial = ctype == "modified" and _code_tokens(new_body) == _code_tokens(old_body)
            changes.append(ChangedFunction(
                name=nm.name, qualified_name=nm.qualified_name, class_name=nm.class_name,
                signature=nm.signature, change_type=ctype,
                new_range=LineRange(nm.start_line, nm.end_line),
                old_range=LineRange(om.start_line, om.end_line) if om else None,
                added_lines=a, removed_lines=r, is_trivial=trivial,
                loops=list(nm.loops), method_calls=list(nm.method_calls),
                id=nm.key, old_source=old_body, new_source=new_body,
                old_loops=list(om.loops) if om else [], new_loops=list(nm.loops),
                old_method_calls=list(om.method_calls) if om else [],
                new_method_calls=list(nm.method_calls),
                old_conditions=list(om.conditions) if om else [], new_conditions=list(nm.conditions),
            ))

        for key, om in old_map.items():
            if key in new_map:
                continue
            r = _slice(removed, om.start_line, om.end_line)
            if not r:
                continue
            covered_rem.update(r)
            changes.append(ChangedFunction(
                name=om.name, qualified_name=om.qualified_name, class_name=om.class_name,
                signature=om.signature, change_type="deleted",
                old_range=LineRange(om.start_line, om.end_line), removed_lines=r,
                loops=list(om.loops), method_calls=list(om.method_calls),
                id=om.key, old_source=_method_source(old_src, om),
                old_loops=list(om.loops), old_method_calls=list(om.method_calls),
                old_conditions=list(om.conditions),
            ))

        changes.sort(key=lambda c: (c.new_range or c.old_range).start_line)
        f.changed_functions = changes
        f.non_function_changes = self._non_function(added, covered_add, new_text,
                                                    removed, covered_rem, old_text)
        return f

    def _extract(self, src: Optional[str]) -> Tuple[List[JavaMethod], Optional[str]]:
        if src is None:
            return [], None
        res = self.extractor.extract(src)
        return res.methods, res.parse_error

    @staticmethod
    def _non_function(added, covered_add, new_text, removed, covered_rem, old_text) -> List[NonFunctionChange]:
        grouped: Dict[Tuple[str, str], List[int]] = {}
        for side, lines, covered, texts in (("added", added, covered_add, new_text),
                                            ("removed", removed, covered_rem, old_text)):
            for n in lines:
                if n in covered:
                    continue
                cat = _categorize(texts[n])
                if cat:
                    grouped.setdefault((cat, side), []).append(n)
        return [NonFunctionChange(type=t, side=s, lines=ls) for (t, s), ls in sorted(grouped.items())]
