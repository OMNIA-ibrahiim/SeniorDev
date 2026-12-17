"""The agent loop (src/agent/agent.py) on top of the fix pipeline's generator and contract output.

  finding -> Agent: retrieve -> check (similarity gate, code present, LLM evidence verdict)
                     -> generate (FixGenerator, retried with the rejection reason) -> or abstain
          -> the same contract dict FixPipeline.run returns (patch, citations, checks) + an "agent" trace

Differences from FixPipeline: the evidence verdict is an extra LLM call, retrieval can run a second
round when the verdict says information is missing, and a "refuted" verdict abstains.
The knowledge gate is always on (config.MIN_KNOWLEDGE_SIMILARITY), there is no no-evidence mode here.
"""
from pathlib import Path
from typing import Optional

from .. import config
from ..models.agent_state import ANSWERED
from ..models.finding import Finding
from ..pipeline import Checks, FixGenerator, abstain_contract, fix_contract
from ..reasoning.evidence_checker import EvidenceChecker
from .agent import Agent


class AgentPipeline:
    def __init__(self, llm, orchestrator, repo_root: Optional[Path], max_attempts=config.MAX_GENERATION_ATTEMPTS,
                 min_similarity=config.MIN_KNOWLEDGE_SIMILARITY, compile_check=True):
        self.repo = Path(repo_root) if repo_root else None
        self.agent = Agent(orchestrator, EvidenceChecker(llm), FixGenerator(llm, self.repo, True, compile_check),
                           min_similarity=min_similarity, max_generation_attempts=max_attempts)

    def run(self, finding: Finding) -> dict:
        state = self.agent.run(finding)
        if state.status == ANSWERED and state.fix is not None:
            support = state.verdict.supporting_evidence_ids if state.verdict else []
            out = fix_contract(finding, self.repo, state.fix, state.evidence_ids, True,
                               extra_support=[i for i in support if i in state.evidence_ids])
        else:
            chk = Checks(attempts=state.generation_attempts, best_similarity=state.best_similarity,
                         errors=[" ".join(e.split())[:300] for e in state.errors])
            out = abstain_contract(finding, self.repo, chk, state.evidence_ids,
                                   state.abstain_reasons or ["no acceptable fix"])
        out["agent"] = {"status": state.status, "retrieval_rounds": state.retrieval_rounds,
                        "generation_attempts": state.generation_attempts,
                        "verdict": state.verdict.status.value if state.verdict else None}
        return out
