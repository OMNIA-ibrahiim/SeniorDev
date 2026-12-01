from dataclasses import dataclass
from typing import Optional

@dataclass
class Evidence:
    evidence_id: str             # used as the citation, e.g. "CWE-89#mitigation_2"
    source: str                  # "knowledge" | "code" | "graph"
    content: str
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    relevance_score: float = 0.0 # 0..1