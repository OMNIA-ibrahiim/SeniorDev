from dataclasses import dataclass, field
from typing import Any, List, Optional

from .evidence import Evidence
from .evidence_verdict import EvidenceVerdict
from .finding import Finding

RUNNING = "running"
ANSWERED = "answered"
ABSTAINED = "abstained"


@dataclass
class AgentState:
    finding: Finding
    evidence: List[Evidence] = field(default_factory=list)
    verdict: Optional[EvidenceVerdict] = None
    fix: Optional[Any] = None
    retrieval_rounds: int = 0
    last_retrieval_added: int = -1
    generation_attempts: int = 0
    max_retrieval_rounds: int = 2
    max_generation_attempts: int = 2
    errors: List[str] = field(default_factory=list)
    abstain_reasons: List[str] = field(default_factory=list)
    status: str = RUNNING

    def add_evidence(self, new: List[Evidence]) -> int:
        by_id = {e.evidence_id: e for e in self.evidence}
        added = 0
        for e in new:
            old = by_id.get(e.evidence_id)
            if old is None:
                added += 1
                by_id[e.evidence_id] = e
            elif e.relevance_score > old.relevance_score:
                by_id[e.evidence_id] = e
        self.evidence = sorted(by_id.values(), key=lambda e: e.relevance_score, reverse=True)
        return added

    def record_error(self, error: str) -> None:
        self.errors.append(error)

    @property
    def evidence_ids(self) -> List[str]:
        return [e.evidence_id for e in self.evidence]

    @property
    def best_similarity(self) -> float:
        return max((e.similarity or 0.0 for e in self.evidence if e.source == "knowledge"), default=0.0)

    @property
    def has_code(self) -> bool:
        return any(e.source == "code" for e in self.evidence)

    @property
    def can_retrieve_more(self) -> bool:
        return self.retrieval_rounds < self.max_retrieval_rounds

    @property
    def can_retry_generation(self) -> bool:
        return self.generation_attempts < self.max_generation_attempts

    @property
    def missing_information(self) -> List[str]:
        return list(self.verdict.missing_information) if self.verdict else []

    def finish(self, status: str) -> None:
        if status not in (ANSWERED, ABSTAINED):
            raise ValueError(f"status must be {ANSWERED!r} or {ABSTAINED!r}, got {status!r}")
        self.status = status
