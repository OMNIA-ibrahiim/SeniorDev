import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from report import run_all, show
from src.llm.mock_llm_client import MockLLMClient
from src.models.evidence_verdict import VerdictStatus
from src.reasoning.evidence_checker import EvidenceChecker
from src.retrieval.mock_evidence import mock_evidence, mock_finding

F, EV = mock_finding(), mock_evidence()


def run(answer):
    raw = answer if isinstance(answer, str) else json.dumps(answer)
    llm = MockLLMClient([raw])
    verdict = EvidenceChecker(llm).check(F, EV)
    show("evidence given", [e.evidence_id for e in EV])
    show("model answered", raw.replace("\n", " ")[:110])
    show("verdict", verdict.status.value)
    show("reasoning", verdict.reasoning[:110])
    show("supporting ids", verdict.supporting_evidence_ids)
    show("contradicting ids", verdict.contradicting_evidence_ids)
    show("missing information", verdict.missing_information)
    return verdict, llm


def test_supported():
    v, llm = run({"status": "supported", "reasoning": "String concatenation in SQL.",
                  "supporting_evidence_ids": ["CWE-89#mitigation_1", "[code:UserDao.java:30-50]"],
                  "contradicting_evidence_ids": [], "missing_information": []})
    show("brackets stripped from id", "[code:UserDao.java:30-50] -> code:UserDao.java:30-50")
    show("prompt contains [CWE-89#mitigation_1]", "[CWE-89#mitigation_1]" in llm.prompts[0])
    assert v.status == VerdictStatus.SUPPORTED
    assert v.supporting_evidence_ids == ["CWE-89#mitigation_1", "code:UserDao.java:30-50"]
    assert "[CWE-89#mitigation_1]" in llm.prompts[0]


def test_invented_ids_are_dropped_and_supported_downgraded():
    show("scenario", "model says supported but cites CWE-999#fake, which was never retrieved")
    v, _ = run({"status": "supported", "reasoning": "x", "supporting_evidence_ids": ["CWE-999#fake"]})
    assert v.status == VerdictStatus.INSUFFICIENT and v.supporting_evidence_ids == []


def test_refuted():
    show("scenario", "model says the code is safe and cites the caller evidence")
    v, _ = run({"status": "refuted", "reasoning": "Input is escaped.",
                "contradicting_evidence_ids": ["graph:caller:UserController.login"]})
    assert v.status == VerdictStatus.REFUTED
    assert v.contradicting_evidence_ids == ["graph:caller:UserController.login"]


def test_insufficient_keeps_missing_information():
    show("scenario", "model asks for caller information")
    v, _ = run({"status": "insufficient", "reasoning": "no caller info",
                "missing_information": ["who calls findUser"]})
    assert v.status == VerdictStatus.INSUFFICIENT and v.missing_information == ["who calls findUser"]


def test_fenced_json_is_accepted():
    show("scenario", "model wraps its JSON in a markdown code fence")
    v, _ = run('```json\n{"status": "supported", "reasoning": "ok", "supporting_evidence_ids": ["CWE-89#description"]}\n```')
    assert v.status == VerdictStatus.SUPPORTED


def test_bad_answers_become_insufficient_not_exceptions():
    for bad in ("not json at all", '{"status": "maybe"}', "[1, 2]", ""):
        show("--- bad answer", repr(bad))
        v, _ = run(bad)
        assert v.status == VerdictStatus.INSUFFICIENT, bad


def test_no_evidence_skips_the_llm():
    llm = MockLLMClient([])
    v = EvidenceChecker(llm).check(F, [])
    show("verdict", v.status.value)
    show("missing information", v.missing_information)
    show("LLM calls made", llm.calls_count)
    assert v.status == VerdictStatus.INSUFFICIENT and llm.calls_count == 0


if __name__ == "__main__":
    run_all(globals(), "EvidenceChecker: does the evidence support the finding?")
