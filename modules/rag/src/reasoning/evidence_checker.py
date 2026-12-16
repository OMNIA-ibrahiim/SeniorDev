import json
import re
from typing import List

from ..models.evidence import Evidence
from ..models.evidence_verdict import EvidenceVerdict, VerdictStatus
from ..models.finding import Finding
from ..prompts.evidence_prompt import build_evidence_prompt

_STATUS_ALIASES = {
    "supported": VerdictStatus.SUPPORTED,
    "refuted": VerdictStatus.REFUTED,
    "insufficient_evidence": VerdictStatus.INSUFFICIENT,
    "insufficient": VerdictStatus.INSUFFICIENT,
}


def _insufficient(reasoning: str, missing: List[str] = None) -> EvidenceVerdict:
    return EvidenceVerdict(VerdictStatus.INSUFFICIENT, reasoning, missing_information=missing or [])


def _as_str_list(value) -> List[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value if str(v).strip()]


class EvidenceChecker:
    def __init__(self, llm):
        self.llm = llm

    def check(self, finding: Finding, evidence: List[Evidence]) -> EvidenceVerdict:
        if not evidence:
            return _insufficient("No evidence was retrieved.", ["any evidence about this finding"])

        raw = self.llm.generate(build_evidence_prompt(finding, evidence))
        known = {e.evidence_id for e in evidence}
        try:
            m = re.search(r"\{.*\}", raw.strip(), re.S)
            obj = json.loads(m.group(0) if m else raw)
            if not isinstance(obj, dict):
                raise ValueError("answer is not a JSON object")
        except (ValueError, AttributeError) as e:
            return _insufficient(f"The checker answer was not valid JSON ({e}).")

        status = _STATUS_ALIASES.get(str(obj.get("status", "")).strip().lower())
        if status is None:
            return _insufficient(f"Unknown status {obj.get('status')!r} in the checker answer.")

        reasoning = str(obj.get("reasoning") or "").strip()
        supporting = [i.strip("[] ") for i in _as_str_list(obj.get("supporting_evidence_ids"))]
        contradicting = [i.strip("[] ") for i in _as_str_list(obj.get("contradicting_evidence_ids"))]
        supporting = [i for i in supporting if i in known]
        contradicting = [i for i in contradicting if i in known]
        missing = _as_str_list(obj.get("missing_information"))

        if status == VerdictStatus.SUPPORTED and not supporting:
            return _insufficient("The checker said 'supported' but cited no real evidence id. " + reasoning,
                                 missing or ["evidence the model can cite"])
        if status == VerdictStatus.REFUTED and not contradicting:
            return _insufficient("The checker said 'refuted' but cited no real evidence id. " + reasoning,
                                 missing)
        if status == VerdictStatus.INSUFFICIENT and not missing:
            missing = ["more relevant evidence"]

        return EvidenceVerdict(status, reasoning, supporting, contradicting,
                               [] if status == VerdictStatus.SUPPORTED else missing)
