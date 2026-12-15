"""Call-graph evidence: callers and callees of the finding's method.

Resolution is by simple method name (no type information), so overloaded or common
names can produce false edges. The evidence text says so; the agent should treat
graph evidence as a lead, not proof.
"""
from pathlib import Path
from typing import Dict, List, Optional

from ..models.evidence import Evidence
from ..models.finding import Finding
from .code_retriever import repo_root_from_env
from .java_source import JavaMethod, index_repo

MAX_PER_DIRECTION = 3
MAX_SNIPPET_CHARS = 700


class GraphRetriever:
    def __init__(self, repo_root: Optional[Path] = None):
        self.root = Path(repo_root) if repo_root else repo_root_from_env()
        self._index: Optional[Dict[str, List[JavaMethod]]] = None

    def _methods(self) -> List[JavaMethod]:
        if self._index is None:
            self._index = index_repo(self.root)
        return [m for ms in self._index.values() for m in ms]

    def _target(self, finding: Finding, methods: List[JavaMethod]) -> Optional[JavaMethod]:
        in_file = [m for m in methods if m.file_path == finding.file_path]
        return (next((m for m in in_file if m.start_line <= finding.line_number <= m.end_line), None)
                or next((m for m in in_file if m.name == finding.method_name), None))

    def retrieve(self, finding: Finding) -> List[Evidence]:
        if not self.root or not self.root.is_dir():
            return []
        methods = self._methods()
        target = self._target(finding, methods)
        if target is None:
            return []
        out: List[Evidence] = []

        callers = [m for m in methods if target.name in m.calls and m is not target]
        for m in callers[:MAX_PER_DIRECTION]:
            out.append(Evidence(
                evidence_id=f"graph:caller:{m.qualified}", source="graph",
                content=(f"{m.qualified} calls {target.name}(...) (matched by method name only).\n"
                         f"{m.source[:MAX_SNIPPET_CHARS]}"),
                file_path=m.file_path, line_start=m.start_line, line_end=m.end_line,
                relevance_score=0.85))

        by_name: Dict[str, List[JavaMethod]] = {}
        for m in methods:
            by_name.setdefault(m.name, []).append(m)
        seen = set()
        for call in target.calls:
            for m in by_name.get(call, []):
                if m is target or m.qualified in seen:
                    continue
                seen.add(m.qualified)
                out.append(Evidence(
                    evidence_id=f"graph:callee:{m.qualified}", source="graph",
                    content=(f"{target.qualified} calls {m.qualified} (matched by method name only).\n"
                             f"{m.source[:MAX_SNIPPET_CHARS]}"),
                    file_path=m.file_path, line_start=m.start_line, line_end=m.end_line,
                    relevance_score=0.8))
                break
            if len(seen) >= MAX_PER_DIRECTION:
                break
        if not callers:
            out.append(Evidence(
                evidence_id=f"graph:no_callers:{target.qualified}", source="graph",
                content=(f"No caller of {target.name} was found in the indexed Java sources. "
                         "It may be unreachable, or called through reflection/frameworks."),
                file_path=target.file_path, line_start=target.start_line, line_end=target.end_line,
                relevance_score=0.6))
        return out
