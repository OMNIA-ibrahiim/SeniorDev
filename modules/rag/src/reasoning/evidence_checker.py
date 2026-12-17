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


def _cwe_of(e: Evidence):
    if e.cwe_id:
        return e.cwe_id
    m = re.match(r"(CWE-\d+)", e.evidence_id)
    return m.group(1) if m else None


def _wrong_topic(finding: Finding, evidence: List[Evidence]):
    """Deterministic topic check (a 3B model cannot judge "same weakness" reliably, ids can).
    Knowledge entries carry their CWE; if there are some and none is the finding's CWE, the knowledge is about
    something else (typical for a finding class the knowledge base does not cover, e.g. CSRF) and the loop must not
    write a fix from it. Skipped when the finding has no CWE (performance) or no entry says which CWE it is about."""
    if not finding.cwe_id or finding.source != "security":
        return None
    known = {c for c in (_cwe_of(e) for e in evidence if e.source == "knowledge") if c}
    if known and finding.cwe_id not in known:
        return (f"The knowledge found is about {', '.join(sorted(known))}, not about {finding.cwe_id}: "
                "the knowledge base does not cover this kind of finding.")
    return None


class EvidenceChecker:
    def __init__(self, llm):
        self.llm = llm

    def check(self, finding: Finding, evidence: List[Evidence]) -> EvidenceVerdict:
        if not evidence:
            return _insufficient("No evidence was retrieved.", ["any evidence about this finding"])

        off_topic = _wrong_topic(finding, evidence)
        if off_topic:
            return _insufficient(off_topic, ["knowledge about this kind of weakness"])

        try:
            raw = self.llm.generate(build_evidence_prompt(finding, evidence))
        except OSError as e:       # timeout / connection error: no verdict, not a crash
            return _insufficient(f"The evidence check could not run ({type(e).__name__}).", ["a working evidence check"])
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
