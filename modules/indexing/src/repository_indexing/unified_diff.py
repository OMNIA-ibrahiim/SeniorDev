"""Minimal, dependency-free parser for `git diff` unified output.

Hunk bodies are parsed by *counting* lines using the numbers in the `@@` header,
so a removed line whose text starts with "-- " (rendered as "--- ...") is never
mistaken for a file header.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESCAPES = {"n": 10, "t": 9, '"': 34, "\\": 92, "r": 13, "a": 7, "b": 8, "f": 12, "v": 11}


@dataclass
class DiffLine:
    kind: str                 # "+" or "-"
    old_no: Optional[int]     # set for "-"
    new_no: Optional[int]     # set for "+"
    text: str


@dataclass
class RawHunk:
    old_start: int
    old_lines: int
    new_start: int
    new_lines: int
    lines: List[DiffLine] = field(default_factory=list)  # only +/- lines (context omitted)


@dataclass
class FileDiff:
    old_path: Optional[str] = None
    new_path: Optional[str] = None
    status: str = "modified"
    is_binary: bool = False
    hunks: List[RawHunk] = field(default_factory=list)

    @property
    def additions(self) -> int:
        return sum(1 for h in self.hunks for l in h.lines if l.kind == "+")

    @property
    def deletions(self) -> int:
        return sum(1 for h in self.hunks for l in h.lines if l.kind == "-")


def _unquote(p: str) -> str:
    """Decode git's C-style quoted paths (e.g. "\\303\\251.java")."""
    p = p.strip("\t")
    if not (len(p) >= 2 and p[0] == '"' and p[-1] == '"'):
        return p
    raw, out, i = p[1:-1], bytearray(), 0
    while i < len(raw):
        c = raw[i]
        if c == "\\" and i + 1 < len(raw):
            n = raw[i + 1]
            if n in "01234567":
                j, digits = i + 1, ""
                while j < len(raw) and len(digits) < 3 and raw[j] in "01234567":
                    digits += raw[j]
                    j += 1
                out.append(int(digits, 8))
                i = j
                continue
            out.append(_ESCAPES.get(n, ord(n) & 0xFF))
            i += 2
            continue
        out.extend(c.encode("utf-8"))
        i += 1
    return out.decode("utf-8", "replace")


def _strip_prefix(p: str) -> Optional[str]:
    p = _unquote(p)
    if p == "/dev/null":
        return None
    return p[2:] if p[:2] in ("a/", "b/") else p


def _parse_git_header(cur: FileDiff, line: str) -> None:
    rest = line[len("diff --git "):]
    quoted = re.fullmatch(r'("(?:\\.|[^"\\])*") ("(?:\\.|[^"\\])*")', rest)
    if quoted:
        cur.old_path = _strip_prefix(quoted.group(1))
        cur.new_path = _strip_prefix(quoted.group(2))
        return
    # Same-path case (everything except renames): "a/X b/X" -> split exactly in half.
    if len(rest) % 2 == 1:
        a, b = rest[: (len(rest) - 1) // 2], rest[(len(rest) + 1) // 2:]
        if a[:2] == "a/" and b[:2] == "b/" and a[2:] == b[2:]:
            cur.old_path = cur.new_path = _unquote(a[2:])
            return
    # Otherwise (rename / quoted names) rely on the "rename from/to" or ---/+++ lines.
    cur.old_path = cur.new_path = None


def _parse_hunk(lines: List[str], i: int, cur: FileDiff) -> int:
    m = _HUNK_RE.match(lines[i])
    if not m:
        return i + 1
    old_start = int(m.group(1))
    old_len = int(m.group(2)) if m.group(2) is not None else 1
    new_start = int(m.group(3))
    new_len = int(m.group(4)) if m.group(4) is not None else 1
    hunk = RawHunk(old_start, old_len, new_start, new_len)
    old_no, new_no = old_start, new_start
    old_rem, new_rem = old_len, new_len
    i += 1
    while i < len(lines) and (old_rem > 0 or new_rem > 0):
        l = lines[i]
        if l.startswith("\\"):            # "\ No newline at end of file"
            i += 1
            continue
        tag = l[:1]
        if tag == "+":
            hunk.lines.append(DiffLine("+", None, new_no, l[1:]))
            new_no += 1
            new_rem -= 1
        elif tag == "-":
            hunk.lines.append(DiffLine("-", old_no, None, l[1:]))
            old_no += 1
            old_rem -= 1
        elif tag == " " or l == "":        # context (empty = blank context line)
            old_no += 1
            new_no += 1
            old_rem -= 1
            new_rem -= 1
        else:
            break
        i += 1
    while i < len(lines) and lines[i].startswith("\\"):
        i += 1
    cur.hunks.append(hunk)
    return i


def parse_unified_diff(text: str) -> List[FileDiff]:
    lines = text.split("\n")
    files: List[FileDiff] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.startswith("diff --git "):
            i += 1
            continue
        cur = FileDiff()
        files.append(cur)
        _parse_git_header(cur, line)
        i += 1
        # extended header lines
        while i < len(lines) and not lines[i].startswith(("diff --git ", "@@")):
            l = lines[i]
            if l.startswith("new file mode"):
                cur.status = "added"
            elif l.startswith("deleted file mode"):
                cur.status = "deleted"
            elif l.startswith("rename from "):
                cur.old_path = _unquote(l[len("rename from "):])
                cur.status = "renamed"
            elif l.startswith("rename to "):
                cur.new_path = _unquote(l[len("rename to "):])
                cur.status = "renamed"
            elif l.startswith(("Binary files", "GIT binary patch")):
                cur.is_binary = True
            elif l.startswith("--- "):
                cur.old_path = _strip_prefix(l[4:])
            elif l.startswith("+++ "):
                cur.new_path = _strip_prefix(l[4:])
            i += 1
        if cur.status == "added":
            cur.old_path = None
        elif cur.status == "deleted":
            cur.new_path = None
        while i < len(lines) and lines[i].startswith("@@"):
            i = _parse_hunk(lines, i, cur)
    return files
