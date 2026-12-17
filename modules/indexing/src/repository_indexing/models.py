"""Output contract of the Diff Parser.

Every downstream module (AST Generator, Call Graph Builder, Semgrep
orchestrator, Regression Detector, RAG Agent) consumes these structures.
Plain dataclasses are used so there are no runtime dependencies; they can be
swapped for Pydantic models later without changing field names.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import List, Optional


@dataclass
class LineRange:
    start_line: int
    end_line: int


@dataclass
class Hunk:
    old_start: int
    old_lines: int
    new_start: int
    new_lines: int
    added_lines: List[int] = field(default_factory=list)    # line numbers in the NEW file
    removed_lines: List[int] = field(default_factory=list)  # line numbers in the OLD file


@dataclass
class ChangedFunction:
    name: str
    qualified_name: str
    class_name: Optional[str]
    signature: str
    change_type: str                      # "added" | "modified" | "deleted"
    new_range: Optional[LineRange] = None  # None when deleted
    old_range: Optional[LineRange] = None  # None when added
    added_lines: List[int] = field(default_factory=list)
    removed_lines: List[int] = field(default_factory=list)
    is_trivial: bool = False              # whitespace / comment-only / reformat
    loops: List[dict] = field(default_factory=list)
    method_calls: List[dict] = field(default_factory=list)
    id: str = ""
    old_source: Optional[str] = None
    new_source: Optional[str] = None
    old_loops: List[dict] = field(default_factory=list)
    new_loops: List[dict] = field(default_factory=list)
    old_method_calls: List[dict] = field(default_factory=list)
    new_method_calls: List[dict] = field(default_factory=list)
    old_conditions: List[dict] = field(default_factory=list)
    new_conditions: List[dict] = field(default_factory=list)


@dataclass
class NonFunctionChange:
    type: str          # "import" | "package" | "annotation" | "comment" | "class_level"
    side: str          # "added" (new-file lines) | "removed" (old-file lines)
    lines: List[int] = field(default_factory=list)


@dataclass
class ChangedFile:
    path: str                              # new path (old path if the file was deleted)
    old_path: Optional[str]                # None when the file was added
    status: str                            # "added" | "modified" | "deleted" | "renamed"
    language: Optional[str]
    is_test: bool = False
    analyzed: bool = False
    skip_reason: Optional[str] = None      # why analyzed == False
    parse_error: Optional[str] = None
    additions: int = 0
    deletions: int = 0
    hunks: List[Hunk] = field(default_factory=list)
    changed_functions: List[ChangedFunction] = field(default_factory=list)
    non_function_changes: List[NonFunctionChange] = field(default_factory=list)
    analysis_backend: Optional[str] = None


@dataclass
class PRInfo:
    base_sha: str
    head_sha: str
    merge_base_sha: Optional[str] = None
    repo: Optional[str] = None
    number: Optional[int] = None
    title: Optional[str] = None


@dataclass
class Summary:
    files_changed: int = 0
    analyzed_files: int = 0
    additions: int = 0
    deletions: int = 0
    functions_changed: int = 0
    truncated: bool = False


@dataclass
class DiffResult:
    pr: PRInfo
    summary: Summary
    files: List[ChangedFile] = field(default_factory=list)
    call_graph: Optional[dict] = None
    data_flow: Optional[dict] = None
    reachability: Optional[dict] = None

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
