import logging

from .. import config
from ..models.agent_state import ABSTAINED, ANSWERED, RUNNING, AgentState
from ..models.evidence_verdict import EvidenceVerdict, VerdictStatus
from ..models.finding import Finding
from .errors import FixRejected
from .planner import Action, Planner

log = logging.getLogger(__name__)


class Agent:
    def __init__(self, orchestrator, checker, generator, planner=None,
                 min_similarity=config.MIN_KNOWLEDGE_SIMILARITY,
                 max_retrieval_rounds=config.MAX_RETRIEVAL_ROUNDS,
                 max_generation_attempts=config.MAX_GENERATION_ATTEMPTS,
                 max_steps=config.MAX_AGENT_STEPS):
        self.orch = orchestrator
        self.checker = checker
        self.generator = generator
        self.planner = planner or Planner()
        self.min_similarity = min_similarity
        self.max_retrieval_rounds = max_retrieval_rounds
        self.max_generation_attempts = max_generation_attempts
        self.max_steps = max_steps

    def run(self, finding: Finding) -> AgentState:
        state = AgentState(finding, max_retrieval_rounds=self.max_retrieval_rounds,
                           max_generation_attempts=self.max_generation_attempts)
        for _ in range(self.max_steps):
            action = self.planner.next_action(state)
            log.debug("%s -> %s", finding.finding_id, action.value)
            if action == Action.RETRIEVE:
                self._retrieve(state)
            elif action == Action.CHECK:
                self._check(state)
            elif action == Action.GENERATE:
                self._generate(state)
            elif action == Action.ABSTAIN:
                self._abstain(state)
            else:
                break
        if state.status == RUNNING:
            if state.fix is not None:
                state.finish(ANSWERED)
            else:
                self._abstain(state, "step limit reached")
        return state

    def _retrieve(self, state: AgentState) -> None:
        if state.retrieval_rounds == 0:
            found = self.orch.retrieve(state.finding)
        else:
            found = self.orch.fetch_more_context(state.finding, "; ".join(state.missing_information))
        state.last_retrieval_added = state.add_evidence(found)
        state.retrieval_rounds += 1
        if state.last_retrieval_added > 0:
            state.verdict = None

    def _check(self, state: AgentState) -> None:
        gaps = []
        if state.best_similarity < self.min_similarity:
            gaps.append(f"no knowledge entry above similarity {self.min_similarity} (best {state.best_similarity:.2f})")
        if not state.has_code:
            gaps.append("source code of the flagged method")
        if gaps:
            state.verdict = EvidenceVerdict(VerdictStatus.INSUFFICIENT, "; ".join(gaps), missing_information=gaps)
            return
        state.verdict = self.checker.check(state.finding, state.evidence)

    def _generate(self, state: AgentState) -> None:
        state.generation_attempts += 1
        try:
            state.fix = self.generator.generate(state)
        except FixRejected as e:
            state.record_error(str(e))

    def _abstain(self, state: AgentState, reason: str = None) -> None:
        reasons = list(state.abstain_reasons)
        if reason:
            reasons.append(reason)
        if state.verdict is not None and state.verdict.status != VerdictStatus.SUPPORTED:
            reasons.append(state.verdict.reasoning)
            reasons.extend(state.verdict.missing_information)
        if state.errors:
            reasons.append(f"model gave no acceptable fix: {state.errors[-1]}")
        state.abstain_reasons = list(dict.fromkeys(r for r in reasons if r))
        state.finish(ABSTAINED)
