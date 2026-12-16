from enum import Enum

from ..models.agent_state import RUNNING, AgentState
from ..models.evidence_verdict import VerdictStatus


class Action(str, Enum):
    RETRIEVE = "retrieve"
    CHECK = "check"
    GENERATE = "generate"
    ABSTAIN = "abstain"
    FINISH = "finish"


class Planner:
    def next_action(self, state: AgentState) -> Action:
        if state.status != RUNNING or state.fix is not None:
            return Action.FINISH
        if state.retrieval_rounds == 0:
            return Action.RETRIEVE
        if state.verdict is None:
            return Action.CHECK

        status = state.verdict.status
        if status == VerdictStatus.SUPPORTED:
            return Action.GENERATE if state.can_retry_generation else Action.ABSTAIN
        if status == VerdictStatus.REFUTED:
            return Action.ABSTAIN
        if state.can_retrieve_more and state.last_retrieval_added != 0:
            return Action.RETRIEVE
        return Action.ABSTAIN
