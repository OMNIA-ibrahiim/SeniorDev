"""State that the agent loop carries from one step to the next.

One AgentState per finding. The planner reads it to decide the next action, and the
agent writes the results of each step back into it.
"""
from dataclasses import dataclass, field
from typing import List, Optional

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
    verdict: Optional[EvidenceVerdict] = None   # latest answer of the evidence checker
    retrieval_rounds: int = 0                   # how many times evidence was fetched (first retrieval counts)
    generation_attempts: int = 0                # how many times the LLM was asked for a fix
    max_retrieval_rounds: int = 2
    max_generation_attempts: int = 2
    errors: List[str] = field(default_factory=list)   # why earlier fix attempts were rejected
    status: str = RUNNING

    def add_evidence(self, new: List[Evidence]) -> int:
        """Merge new evidence, keep the best-scored copy of each id, return how many ids were new."""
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
