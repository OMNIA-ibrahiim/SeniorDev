import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.llm.mock_llm_client import MockLLMClient
from src.models.evidence_verdict import VerdictStatus
from src.reasoning.evidence_checker import EvidenceChecker
from src.retrieval.mock_evidence import mock_evidence, mock_finding

F, EV = mock_finding(), mock_evidence()


def run(answer):
    llm = MockLLMClient([answer if isinstance(answer, str) else json.dumps(answer)])
    return EvidenceChecker(llm).check(F, EV), llm


def test_supported():
    v, llm = run({"status": "supported", "reasoning": "String concatenation in SQL.",
                  "supporting_evidence_ids": ["CWE-89#mitigation_1", "[code:UserDao.java:30-50]"],
                  "contradicting_evidence_ids": [], "missing_information": []})
    assert v.status == VerdictStatus.SUPPORTED
    assert v.supporting_evidence_ids == ["CWE-89#mitigation_1", "code:UserDao.java:30-50"]
    assert "[CWE-89#mitigation_1]" in llm.prompts[0]        


def test_invented_ids_are_dropped_and_supported_downgraded():
    v, _ = run({"status": "supported", "reasoning": "x", "supporting_evidence_ids": ["CWE-999#fake"]})
    assert v.status == VerdictStatus.INSUFFICIENT and v.supporting_evidence_ids == []


def test_refuted():
    v, _ = run({"status": "refuted", "reasoning": "Input is escaped.",
                "contradicting_evidence_ids": ["graph:caller:UserController.login"]})
    assert v.status == VerdictStatus.REFUTED
    assert v.contradicting_evidence_ids == ["graph:caller:UserController.login"]


def test_insufficient_keeps_missing_information():
    v, _ = run({"status": "insufficient", "reasoning": "no caller info",
                "missing_information": ["who calls findUser"]})
    assert v.status == VerdictStatus.INSUFFICIENT and v.missing_information == ["who calls findUser"]


def test_fenced_json_is_accepted():
    v, _ = run('```json\n{"status": "supported", "reasoning": "ok", "supporting_evidence_ids": ["CWE-89#description"]}\n```')
    assert v.status == VerdictStatus.SUPPORTED


def test_bad_answers_become_insufficient_not_exceptions():
    for bad in ("not json at all", '{"status": "maybe"}', "[1, 2]", ""):
        v, _ = run(bad)
        assert v.status == VerdictStatus.INSUFFICIENT, bad


def test_no_evidence_skips_the_llm():
    llm = MockLLMClient([])
    v = EvidenceChecker(llm).check(F, [])
    assert v.status == VerdictStatus.INSUFFICIENT and llm.calls_count == 0


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
