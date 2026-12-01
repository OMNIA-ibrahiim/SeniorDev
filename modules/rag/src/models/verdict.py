from dataclasses import dataclass, field
from typing import List

@dataclass
class Verdict:
    status: str                  # "supported" | "contradicted" | "insufficient"
    reasoning: str
    supporting_evidence_ids: List[str] = field(default_factory=list)
    contradicting_evidence_ids: List[str] = field(default_factory=list)
    missing_information: List[str] = field(default_factory=list)

@dataclass
class AgentResult:
    finding_id: str
    verdict: Verdict
    confidence: float
    explanation: str
    fixed_code: str
    status: str = "unverified"   # verification added later