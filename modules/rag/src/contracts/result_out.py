"""AgentResult -> RAG output contract (dry-run 01, section 5.7): typed citations, unified diff, abstain."""
import difflib
from pathlib import Path
from typing import Optional

from ..models.finding import Finding
from ..models.verdict import AgentResult

# Proposed test-catalog ids per CWE. The Sandbox owner has to confirm these names (decision D1).
REQUIRED_TESTS = {
    "CWE-89": ["sqli.payload_rejected"],
    "CWE-79": ["xss.payload_escaped"],
    "CWE-78": ["cmdi.payload_rejected"],
    "CWE-22": ["path.traversal_blocked"],
}
PERF_TESTS = ["perf.scaling_ok"]


def citation(evidence_id: str) -> dict:
    if evidence_id.startswith("CWE-"):
        return {"type": "cwe", "ref": evidence_id.split("#")[0], "detail": evidence_id.partition("#")[2] or None}
    if evidence_id.startswith("CVE-"):
        return {"type": "cve", "ref": evidence_id, "detail": None}
    if evidence_id.startswith("code:"):
        _, file, rng = (evidence_id.split(":", 2) + ["", ""])[:3]
        return {"type": "code", "ref": file, "detail": rng or None}
    if evidence_id.startswith("graph:"):
        _, kind, ref = (evidence_id.split(":", 2) + ["", ""])[:3]
        return {"type": "code", "ref": ref, "detail": kind}
    return {"type": "reference", "ref": evidence_id, "detail": None}


def build_patch(finding: Finding, fixed_code: str, repo_root: Optional[Path]) -> Optional[str]:
    """Unified diff replacing the finding's lines (line_number..line_end) with fixed_code.
    Returns None if the original file is not available."""
    if not repo_root or not fixed_code.strip():
        return None
    p = Path(repo_root) / finding.file_path
    if not p.is_file():
        return None
    old = p.read_text(errors="replace").splitlines(keepends=True)
    s, e = finding.line_number, finding.line_end or finding.line_number
    new_block = fixed_code.rstrip("\n").splitlines(keepends=True)
    if new_block and not new_block[-1].endswith("\n"):
        new_block[-1] += "\n"
    new = old[:s - 1] + new_block + old[e:]
    return "".join(difflib.unified_diff(old, new, fromfile=f"a/{finding.file_path}",
                                        tofile=f"b/{finding.file_path}"))


def to_contract(result: AgentResult, finding: Finding, repo_root: Optional[Path] = None,
                patch_artifact_id: Optional[str] = None, patch: Optional[str] = None) -> dict:
    """patch: a ready unified diff (e.g. one that also adds imports); if None it is built from fixed_code."""
    abstained = result.verdict.status == "insufficient" or not result.fixed_code.strip()
    base = {"finding_id": finding.finding_id, "run_id": finding.run_id,
            "status": "abstained" if abstained else "answered",
            "fix_confidence": result.confidence}
    if abstained:
        return {**base, "explanation": None, "citations": [], "fix_summary": None, "patch": None,
                "patch_artifact_id": None, "required_test_ids": [],
                "missing_information": result.verdict.missing_information}
    tests = PERF_TESTS if finding.source == "performance" else REQUIRED_TESTS.get(finding.cwe_id or "", [])
    return {**base, "explanation": result.explanation,
            "citations": [citation(i) for i in result.verdict.supporting_evidence_ids],
            "fix_summary": result.explanation.split(". ")[0].rstrip(".") + ".",
            "patch": patch if patch is not None else build_patch(finding, result.fixed_code, repo_root),
            "patch_artifact_id": patch_artifact_id, "required_test_ids": tests,
            "missing_information": []}
