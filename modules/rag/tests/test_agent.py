import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from report import run_all, show
from src.agent.agent import Agent
from src.agent.errors import FixRejected
from src.agent.planner import Planner
from src.llm.mock_llm_client import MockLLMClient
from src.models.agent_state import ABSTAINED, ANSWERED
from src.models.evidence import Evidence
from src.reasoning.evidence_checker import EvidenceChecker
from src.retrieval.mock_evidence import mock_finding

F = mock_finding()


def knowledge(similarity=0.8, eid="CWE-89#mitigation_1"):
    return Evidence(eid, "knowledge", "Use prepared statements.", relevance_score=1.0, similarity=similarity)


def code():
    return Evidence("code:UserDao.java:30-50", "code", "public User findUser(String name) {}",
                    line_start=30, line_end=50, relevance_score=0.9)


SUPPORTED = json.dumps({"status": "supported", "reasoning": "ok", "supporting_evidence_ids": ["CWE-89#mitigation_1"]})
INSUFFICIENT = json.dumps({"status": "insufficient_evidence", "reasoning": "weak",
                           "missing_information": ["who calls findUser"]})
REFUTED = json.dumps({"status": "refuted", "reasoning": "escaped", "contradicting_evidence_ids": ["code:UserDao.java:30-50"]})


class RecordingPlanner(Planner):
    def __init__(self):
        self.actions = []

    def next_action(self, state):
        action = super().next_action(state)
        self.actions.append(action.value)
        return action


class StubOrchestrator:
    def __init__(self, first, more=None):
        self.first, self.more = first, more or []
        self.more_calls = []

    def retrieve(self, finding):
        return list(self.first)

    def fetch_more_context(self, finding, missing_info):
        self.more_calls.append(missing_info)
        return list(self.more)


class StubGenerator:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def generate(self, state):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def build(orch, answers, outcomes=("fix",)):
    llm = MockLLMClient(answers)
    gen = StubGenerator(outcomes)
    planner = RecordingPlanner()
    return Agent(orch, EvidenceChecker(llm), gen, planner=planner), llm, gen, planner


def report(state, planner, llm, gen, orch):
    show("steps taken", " -> ".join(planner.actions))
    show("final status", state.status)
    show("retrieval rounds", state.retrieval_rounds)
    show("evidence ids", state.evidence_ids)
    show("checker LLM calls", llm.calls_count)
    show("generator calls", gen.calls)
    show("extra-context queries", orch.more_calls)
    show("fix", state.fix)
    show("generation errors", state.errors)
    show("abstain reasons", state.abstain_reasons)


def test_happy_path():
    show("scenario", "good evidence, checker says supported, generator succeeds first time")
    orch = StubOrchestrator([knowledge(), code()])
    agent, llm, gen, planner = build(orch, [SUPPORTED])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ANSWERED and state.fix == "fix"
    assert state.retrieval_rounds == 1 and state.generation_attempts == 1
    assert llm.calls_count == 1 and gen.calls == 1


def test_fetches_more_context_then_succeeds():
    show("scenario", "first verdict insufficient, second retrieval brings a caller, then supported")
    orch = StubOrchestrator([knowledge(), code()], more=[Evidence("graph:caller:X", "graph", "X calls findUser")])
    agent, llm, gen, planner = build(orch, [INSUFFICIENT, SUPPORTED])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ANSWERED
    assert orch.more_calls == ["who calls findUser"]
    assert "graph:caller:X" in state.evidence_ids
    assert state.retrieval_rounds == 2 and llm.calls_count == 2


def test_stops_when_more_context_adds_nothing():
    show("scenario", "insufficient, and the extra retrieval returns only evidence already known")
    orch = StubOrchestrator([knowledge(), code()], more=[knowledge()])
    agent, llm, gen, planner = build(orch, [INSUFFICIENT])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ABSTAINED and gen.calls == 0
    assert len(orch.more_calls) == 1
    assert "who calls findUser" in state.abstain_reasons


def test_refuted_abstains_without_generating():
    show("scenario", "checker says the code is already safe")
    orch = StubOrchestrator([knowledge(), code()])
    agent, llm, gen, planner = build(orch, [REFUTED])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ABSTAINED and gen.calls == 0
    assert "escaped" in state.abstain_reasons


def test_generation_retry_then_success():
    show("scenario", "first fix rejected (does not compile), second fix accepted")
    orch = StubOrchestrator([knowledge(), code()])
    agent, llm, gen, planner = build(orch, [SUPPORTED], outcomes=[FixRejected("does not compile"), "fix"])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    show("generation attempts", state.generation_attempts)
    assert state.status == ANSWERED and state.generation_attempts == 2
    assert state.errors == ["does not compile"]
    assert llm.calls_count == 1


def test_generation_always_rejected_abstains():
    show("scenario", "both fix attempts rejected")
    orch = StubOrchestrator([knowledge(), code()])
    agent, llm, gen, planner = build(orch, [SUPPORTED], outcomes=[FixRejected("bad json"), FixRejected("bad syntax")])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ABSTAINED and state.fix is None and gen.calls == 2
    assert any("bad syntax" in r for r in state.abstain_reasons)


def test_low_similarity_never_calls_the_llm():
    show("scenario", "best knowledge similarity is 0.2, below the 0.30 gate")
    orch = StubOrchestrator([knowledge(similarity=0.2), code()])
    agent, llm, gen, planner = build(orch, [])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ABSTAINED and llm.calls_count == 0 and gen.calls == 0
    assert any("similarity" in r for r in state.abstain_reasons)


def test_missing_code_never_calls_the_llm():
    show("scenario", "knowledge found but the method source code was not")
    orch = StubOrchestrator([knowledge()])
    agent, llm, gen, planner = build(orch, [])
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ABSTAINED and llm.calls_count == 0
    assert "source code of the flagged method" in state.abstain_reasons


def test_step_limit_abstains():
    show("scenario", "step limit set to 1, so the loop cannot finish")
    orch = StubOrchestrator([knowledge(), code()])
    agent, llm, gen, planner = build(orch, [SUPPORTED])
    agent.max_steps = 1
    state = agent.run(F)
    report(state, planner, llm, gen, orch)
    assert state.status == ABSTAINED and "step limit reached" in state.abstain_reasons


if __name__ == "__main__":
    run_all(globals(), "Agent loop: retrieve -> check -> generate, or abstain")
