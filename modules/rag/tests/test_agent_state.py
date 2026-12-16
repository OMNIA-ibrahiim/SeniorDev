"""AgentState bookkeeping (no database, no LLM).
Run from repo root: python modules/rag/tests/test_agent_state.py"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.models.agent_state import ABSTAINED, ANSWERED, RUNNING, AgentState
from src.models.evidence import Evidence
from src.models.evidence_verdict import EvidenceVerdict, VerdictStatus
from src.models.finding import Finding

f = Finding("fnd_1", "sql_injection", "src/A.java", "find", 10, "SQL built by concatenation", "code")


def test_add_evidence_dedupes_and_sorts():
    s = AgentState(f)
    assert s.add_evidence([Evidence("A", "knowledge", "a", relevance_score=0.4, similarity=0.7),
                           Evidence("B", "code", "b", relevance_score=0.9)]) == 2
    assert s.add_evidence([Evidence("A", "knowledge", "a2", relevance_score=0.8, similarity=0.7),
                           Evidence("C", "graph", "c", relevance_score=0.1)]) == 1
    assert s.evidence_ids == ["B", "A", "C"]
    assert next(e for e in s.evidence if e.evidence_id == "A").content == "a2"   # better score replaced it


def test_best_similarity_uses_knowledge_only():
    s = AgentState(f)
    assert s.best_similarity == 0.0
    s.add_evidence([Evidence("K", "knowledge", "k", similarity=0.66), Evidence("C", "code", "c", similarity=0.99)])
    assert s.best_similarity == 0.66


def test_limits():
    s = AgentState(f, max_retrieval_rounds=2, max_generation_attempts=1)
    assert s.can_retrieve_more and s.can_retry_generation
    s.retrieval_rounds, s.generation_attempts = 2, 1
    assert not s.can_retrieve_more and not s.can_retry_generation


def test_missing_information_and_errors():
    s = AgentState(f)
    assert s.missing_information == []
    s.verdict = EvidenceVerdict(VerdictStatus.INSUFFICIENT, "weak", missing_information=["sanitizer"])
    assert s.missing_information == ["sanitizer"]
    s.record_error("does not compile")
    assert s.errors == ["does not compile"]


def test_finish():
    s = AgentState(f)
    assert s.status == RUNNING
    s.finish(ANSWERED)
    assert s.status == ANSWERED
    s.finish(ABSTAINED)
    try:
        s.finish("maybe")
    except ValueError:
        return
    raise AssertionError("finish() accepted an invalid status")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
