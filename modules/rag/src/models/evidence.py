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
    relevance_score: float = 0.0 # 0..1, RELATIVE to the other hits of the same query (best hit = 1.0)
    similarity: Optional[float] = None  # absolute cosine similarity of query and entry (knowledge only)
    cwe_id: Optional[str] = None        # weakness class of a knowledge entry (None for patterns and non-knowledge evidence)
    import_class: Optional[str] = None  # project helper evidence: fully qualified class a fix must import to use it
