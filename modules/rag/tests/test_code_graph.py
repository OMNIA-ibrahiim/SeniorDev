"""Run from repo root: python modules/rag/tests/test_code_graph.py"""
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from src.models.finding import Finding
from src.retrieval.code_retriever import CodeRetriever
from src.retrieval.graph_retriever import GraphRetriever

DEMO = HERE / "fixtures" / "demo"
f = Finding(finding_id="F1", finding_type="sql_injection", file_path="src/dao/UserDao.java",
            method_name="findUser", line_number=14, description="x", code_snippet="x", cwe_id="CWE-89")

code = CodeRetriever(DEMO).retrieve(f)
assert len(code) == 1 and code[0].evidence_id == "code:UserDao.java:12-17", code[0].evidence_id
assert "executeQuery" in code[0].content

ids = [e.evidence_id for e in GraphRetriever(DEMO).retrieve(f)]
print(ids)
assert "graph:caller:UserController.login" in ids
assert "graph:callee:UserDao.map" in ids

# wrong line number: falls back to the method name
g = Finding("F3", "sql_injection", "src/dao/UserDao.java", "findUser", 999, "x", "x")
assert CodeRetriever(DEMO).retrieve(g)[0].evidence_id.startswith("code:UserDao.java:12")

# missing repo or file gives empty evidence, not an error
assert CodeRetriever(DEMO / "nope").retrieve(f) == []
assert GraphRetriever(DEMO / "nope").retrieve(f) == []
print("code+graph ok")
