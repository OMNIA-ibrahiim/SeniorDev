import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from report import run_all, show
from src.models.agent_state import ABSTAINED, ANSWERED, RUNNING, AgentState
from src.models.evidence import Evidence
from src.models.evidence_verdict import EvidenceVerdict, VerdictStatus
from src.models.finding import Finding

f = Finding("fnd_1", "sql_injection", "src/A.java", "find", 10, "SQL built by concatenation", "code")


def test_add_evidence_dedupes_and_sorts():
    s = AgentState(f)
    first = s.add_evidence([Evidence("A", "knowledge", "a", relevance_score=0.4, similarity=0.7),
                            Evidence("B", "code", "b", relevance_score=0.9)])
    show("first batch  A(0.4) B(0.9)  new ids", first)
    second = s.add_evidence([Evidence("A", "knowledge", "a2", relevance_score=0.8, similarity=0.7),
                             Evidence("C", "graph", "c", relevance_score=0.1)])
    show("second batch A(0.8) C(0.1)  new ids", second)
    show("order after merge", s.evidence_ids)
    content_a = next(e for e in s.evidence if e.evidence_id == "A").content
    show("content kept for A", content_a)
    assert first == 2 and second == 1
    assert s.evidence_ids == ["B", "A", "C"]
    assert content_a == "a2"


def test_best_similarity_uses_knowledge_only():
    s = AgentState(f)
    show("empty state", s.best_similarity)
    assert s.best_similarity == 0.0
    s.add_evidence([Evidence("K", "knowledge", "k", similarity=0.66), Evidence("C", "code", "c", similarity=0.99)])
    show("knowledge 0.66 + code 0.99", s.best_similarity)
    assert s.best_similarity == 0.66


def test_limits():
    s = AgentState(f, max_retrieval_rounds=2, max_generation_attempts=1)
    show("fresh", f"can_retrieve_more={s.can_retrieve_more} can_retry_generation={s.can_retry_generation}")
    assert s.can_retrieve_more and s.can_retry_generation
    s.retrieval_rounds, s.generation_attempts = 2, 1
    show("after 2 rounds / 1 attempt", f"can_retrieve_more={s.can_retrieve_more} can_retry_generation={s.can_retry_generation}")
    assert not s.can_retrieve_more and not s.can_retry_generation


def test_missing_information_and_errors():
    s = AgentState(f)
    show("no verdict yet", s.missing_information)
    assert s.missing_information == []
    s.verdict = EvidenceVerdict(VerdictStatus.INSUFFICIENT, "weak", missing_information=["sanitizer"])
    show("after insufficient verdict", s.missing_information)
    assert s.missing_information == ["sanitizer"]
    s.record_error("does not compile")
    show("errors", s.errors)
    assert s.errors == ["does not compile"]


def test_finish():
    s = AgentState(f)
    show("initial status", s.status)
    assert s.status == RUNNING
    s.finish(ANSWERED)
    show("after finish(answered)", s.status)
    assert s.status == ANSWERED
    s.finish(ABSTAINED)
    try:
        s.finish("maybe")
    except ValueError as e:
        show("finish('maybe') raised", e)
        return
    raise AssertionError("finish() accepted an invalid status")


if __name__ == "__main__":
    run_all(globals(), "AgentState: bookkeeping for one finding")
