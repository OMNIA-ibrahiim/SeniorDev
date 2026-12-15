"""Code evidence: the method that contains the finding, read straight from the checked-out repo."""
import os
from pathlib import Path
from typing import List, Optional

from ..models.evidence import Evidence
from ..models.finding import Finding
from .java_source import parse_file

CONTEXT_LINES = 12  # fallback window when the file cannot be parsed into methods


def repo_root_from_env() -> Optional[Path]:
    r = os.getenv("REPO_ROOT")
    return Path(r).expanduser() if r else None


class CodeRetriever:
    def __init__(self, repo_root: Optional[Path] = None):
        self.root = Path(repo_root) if repo_root else repo_root_from_env()

    def retrieve(self, finding: Finding) -> List[Evidence]:
        if not self.root:
            return []
        path = self.root / finding.file_path
        if not path.is_file():
            return []
        methods = parse_file(path, finding.file_path)
        hit = next((m for m in methods if m.start_line <= finding.line_number <= m.end_line), None)
        if hit is None and finding.method_name:
            hit = next((m for m in methods if m.name == finding.method_name), None)
        if hit:
            return [Evidence(
                evidence_id=f"code:{Path(hit.file_path).name}:{hit.start_line}-{hit.end_line}",
                source="code", content=hit.source, file_path=hit.file_path,
                line_start=hit.start_line, line_end=hit.end_line, relevance_score=0.95)]
        lines = path.read_text(errors="replace").splitlines()
        lo = max(1, finding.line_number - CONTEXT_LINES)
        hi = min(len(lines), finding.line_number + CONTEXT_LINES)
        return [Evidence(
            evidence_id=f"code:{path.name}:{lo}-{hi}", source="code",
            content="\n".join(lines[lo - 1:hi]), file_path=finding.file_path,
            line_start=lo, line_end=hi, relevance_score=0.7)]
