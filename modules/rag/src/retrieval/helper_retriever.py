"""Project helpers as evidence: security-related static methods that already exist in the repository.

A fix that reuses `demo.util.HtmlEscaper.escape` is better than one that re-implements escaping,
but the model cannot know the helper exists. This finds candidate helpers by name (per weakness class),
and the evidence text carries the fully qualified class so the model can list it under "imports".
Matching is by method name only, so the text says these are leads, like the call-graph evidence.
"""
import re
from pathlib import Path
from typing import List, Optional

from ..models.evidence import Evidence
from ..models.finding import Finding
from .code_retriever import repo_root_from_env
from .java_source import JavaMethod, index_repo
from .cwe_hint import guess_cwe

HELPER_NAMES = {
    "CWE-79": r"escape|encode|sanitiz|html",
    "CWE-89": r"escape|sanitiz|quote|prepare|param",
    "CWE-78": r"valid|sanitiz|allow|escape|quote",
    "CWE-22": r"safe|valid|normaliz|resolve|canonical|sanitiz|insidebase",
}
MAX_HELPERS = 2
MAX_SOURCE_CHARS = 600


def _signature(m: JavaMethod) -> str:
    return m.source.split("{", 1)[0].strip()


def _is_static(m: JavaMethod) -> bool:
    return bool(re.search(r"\bstatic\b", _signature(m)))


class HelperRetriever:
    def __init__(self, repo_root: Optional[Path] = None):
        self.root = Path(repo_root) if repo_root else repo_root_from_env()

    def retrieve(self, finding: Finding) -> List[Evidence]:
        pattern = HELPER_NAMES.get(guess_cwe(finding) or "")
        if not pattern or not self.root or not self.root.is_dir():
            return []
        out = []
        for rel, methods in index_repo(self.root).items():
            package = self._package(rel)
            for m in methods:
                if (rel == finding.file_path and m.name == finding.method_name) or not _is_static(m):
                    continue
                if not re.search(pattern, m.name, re.I) or not m.class_name:
                    continue
                fq = f"{package}.{m.class_name}" if package else m.class_name
                out.append(Evidence(
                    evidence_id=f"graph:helper:{m.class_name}.{m.name}", source="graph",
                    content=(f"Helper that already exists in this project (found by method name only, check it fits): "
                             f"{fq}.{m.name}. To use it, add \"{fq}\" to \"imports\".\n"
                             f"{_signature(m)}\n{m.source[:MAX_SOURCE_CHARS]}"),
                    file_path=rel, line_start=m.start_line, line_end=m.end_line, relevance_score=0.8,
                    import_class=fq if package else None))
        return out[:MAX_HELPERS]

    def _package(self, rel: str) -> str:
        try:
            text = (self.root / rel).read_text(errors="replace")
        except OSError:
            return ""
        m = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
        return m.group(1) if m else ""
