"""Fix pipeline with the mock LLM and a stub retriever (no database, no Ollama).
Run from repo root: python modules/rag/tests/test_pipeline.py"""
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from src.contracts.aggregator import aggregate
from src.llm.mock_llm_client import MockLLMClient
from src.models.evidence import Evidence
from src.pipeline import FixPipeline
from src.retrieval.code_retriever import CodeRetriever

REPO = HERE.parents[2] / "demo-repos" / "vuln-sqli"
finding = aggregate(REPO / "expected.json", repo_root=REPO)[0]


class StubRetriever:
    def __init__(self, sim):
        self.sim = sim

    def retrieve(self, f):
        return [Evidence("CWE-89#mitigation_1", "knowledge", "Use prepared statements.", relevance_score=1.0,
                         similarity=self.sim),
                *CodeRetriever(REPO).retrieve(f),
                Evidence("graph:caller:UserService.lookup", "graph", "UserService.lookup calls findEmail",
                         relevance_score=0.85)]


GOOD = json.dumps({
    "explanation": "The name is concatenated into the SQL string. A PreparedStatement sends it as data.",
    "evidence_ids": ["CWE-89#mitigation_1", "CVE-0000-0000"],          # second one is invented
    "imports": ["java.sql.PreparedStatement"],
    "fixed_method": "public String findEmail(String name) throws SQLException {\n"
                    "    PreparedStatement stmt = conn.prepareStatement(\"SELECT email FROM users WHERE name = ?\");\n"
                    "    stmt.setString(1, name);\n"
                    "    ResultSet rs = stmt.executeQuery();\n"
                    "    return rs.next() ? rs.getString(\"email\") : null;\n}"})
NOT_COMPILING = json.dumps({"explanation": "x", "evidence_ids": ["CWE-89#mitigation_1"], "imports": [],
                            "fixed_method": "public String findEmail(String name) throws SQLException {\n"
                                            "    return undefinedVariable;\n}"})

# 1. invalid JSON first, then a good answer: retry works, invented citation dropped, import added
llm = MockLLMClient(["this is not json", GOOD])
out = FixPipeline(llm, StubRetriever(0.8), REPO).run(finding)
print(out["patch"])
c = out["checks"]
assert out["status"] == "answered" and c["attempts"] == 2 and llm.calls_count == 2, (out["status"], c)
assert "not valid JSON" in llm.prompts[1]                         # the model is told what was wrong
assert c["cited"] == ["CWE-89#mitigation_1"] and c["dropped_citations"] == ["CVE-0000-0000"]
assert [x["type"] for x in out["citations"]] == ["cwe", "code"]
assert "+import java.sql.PreparedStatement;" in out["patch"] and "-        Statement stmt" in out["patch"]
assert "+        PreparedStatement stmt" in out["patch"]           # re-indented to the class body
assert out["required_test_ids"] == ["sqli.payload_rejected"]
assert 0 < out["fix_confidence"] < 0.8
if shutil.which("javac"):
    assert c["compiles"] is True

# 2. weak evidence: abstain without calling the LLM
llm = MockLLMClient([GOOD])
out = FixPipeline(llm, StubRetriever(0.4), REPO).run(finding)
assert out["status"] == "abstained" and llm.calls_count == 0 and out["patch"] is None
assert "similarity" in out["missing_information"][0]

# 3. two answers that do not compile: abstain, give the reason
if shutil.which("javac"):
    llm = MockLLMClient([NOT_COMPILING, NOT_COMPILING])
    out = FixPipeline(llm, StubRetriever(0.8), REPO).run(finding)
    assert out["status"] == "abstained" and llm.calls_count == 2
    assert "does not compile" in out["missing_information"][0], out["missing_information"]
    assert "cannot find symbol" in llm.prompts[1]                 # compiler error fed back

# 4. model forgets the import and indents like a copy-paste: import added, body indented once
forgot = json.loads(GOOD)
forgot["imports"] = []
forgot["fixed_method"] = forgot["fixed_method"].replace("\n    ", "\n            ").replace("\n}", "\n        }")
out = FixPipeline(MockLLMClient([json.dumps(forgot)]), StubRetriever(0.8), REPO).run(finding)
assert out["status"] == "answered", out
assert "+import java.sql.PreparedStatement;" in out["patch"]
assert "+        stmt.setString(1, name);" in out["patch"], out["patch"]

# 5. same code, only reformatted: counts as "no fix"
same = json.loads(GOOD)
same["fixed_method"] = ("public String findEmail(String name) throws SQLException { Statement stmt = conn.createStatement(); "
                        "ResultSet rs = stmt.executeQuery(\"SELECT email FROM users WHERE name = '\" + name + \"'\"); "
                        "return rs.next() ? rs.getString(\"email\") : null; }")
out = FixPipeline(MockLLMClient([json.dumps(same)] * 2), StubRetriever(0.8), REPO).run(finding)
assert out["status"] == "abstained" and "identical" in out["missing_information"][0], (out["status"], out["checks"], out.get("fixed_method"))

print("pipeline ok")
