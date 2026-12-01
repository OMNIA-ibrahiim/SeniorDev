
from dataclasses import dataclass, field
from enum import Enum


class VerdictStatus(str, Enum):
    SUPPORTED = "supported"
    REFUTED = "refuted"
    INSUFFICIENT = "insufficient_evidence"


@dataclass
class EvidenceVerdict:
    status: VerdictStatus
    reasoning: str
    supporting_evidence_ids: list[str] = field(default_factory=list)
    contradicting_evidence_ids: list[str] = field(default_factory=list)
    missing_information: list[str] = field(default_factory=list)
