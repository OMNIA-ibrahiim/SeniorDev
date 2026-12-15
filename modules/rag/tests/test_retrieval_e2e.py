"""Run from the repo root: python modules/rag/tests/test_retrieval_e2e.py"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.models.finding import Finding
from src.retrieval.retriever import RetrievalOrchestrator
from src.retrieval.mock_evidence import mock_finding

orch = RetrievalOrchestrator()
sec = mock_finding()
perf = Finding(finding_id="F2", finding_type="time_complexity", file_path="src/Util.java",
               method_name="dedupe", line_number=10, source="performance",
               description="Nested loops compare every pair; measured O(n^2).",
               code_snippet="for (int i...) for (int j...) if (a[i].equals(a[j])) ...")

sec_ev, perf_ev = orch.retrieve(sec), orch.retrieve(perf)
for f, ev in ((sec, sec_ev), (perf, perf_ev)):
    print(f.finding_id, f.source, "->", [(e.evidence_id, e.relevance_score) for e in ev[:5]])
assert any(e.evidence_id.startswith("CWE-89") for e in sec_ev[:3]), "security finding should hit CWE-89"
assert perf_ev and all(e.evidence_id.startswith("PERF-") for e in perf_ev), "performance finding should only get patterns"
print("e2e ok")
