"""Needs the db container + migration 002. Run from repo root: python modules/rag/tests/test_store.py"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.contracts.aggregator import aggregate
from src.contracts.store import save_findings, save_attempt, latest_attempt
from src.knowledge.load_kb import connect

FX = Path(__file__).resolve().parent / "fixtures"
fs = aggregate(FX / "security_findings.json", repo_root=FX / "demo")
save_findings(fs)
n1 = save_attempt({"finding_id": fs[0].finding_id, "status": "answered", "explanation": "e",
                   "citations": [{"type": "cwe", "ref": "CWE-89", "detail": None}], "fix_summary": "s",
                   "patch": "--- a\n+++ b\n", "fix_confidence": 0.8}, ["CWE-89#description"])
n2 = save_attempt({"finding_id": fs[0].finding_id, "status": "abstained", "fix_confidence": 0.1})
assert (n1, n2) == (1, 2), (n1, n2)
assert latest_attempt(fs[0].finding_id)["status"] == "abstained"
with connect() as c, c.cursor() as cur:          # clean up the test rows
    cur.execute("DELETE FROM rag_findings WHERE finding_id = %s", (fs[0].finding_id,))
    c.commit()
print("store ok")
