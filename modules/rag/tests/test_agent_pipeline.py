"""Agent loop + FixGenerator + contract output, mock LLM and stub retriever (no database, no Ollama).
Run from repo root: python modules/rag/tests/test_agent_pipeline.py"""
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from src import config
from src.agent.runner import AgentPipeline
from src.contracts.aggregator import aggregate
from src.llm.mock_llm_client import MockLLMClient
from src.models.evidence import Evidence
from src.pipeline import ABSTAIN_SIMILARITY
from src.retrieval.code_retriever import CodeRetriever

REPO = HERE.parents[2] / "demo-repos" / "vuln-sqli"
finding = aggregate(REPO / "expected.json", repo_root=REPO)[0]
assert ABSTAIN_SIMILARITY == config.MIN_KNOWLEDGE_SIMILARITY       # one threshold for both flows


class StubRetriever:
    def __init__(self, sim):
        self.sim = sim

    def retrieve(self, f):
        return [Evidence("CWE-89#mitigation_1", "knowledge", "Use prepared statements.", relevance_score=1.0,
                         similarity=self.sim), *CodeRetriever(REPO).retrieve(f)]

    def fetch_more_context(self, f, missing):
        return []


SUPPORTED = json.dumps({"status": "supported", "reasoning": "string concatenation reaches executeQuery",
                        "supporting_evidence_ids": ["CWE-89#mitigation_1"]})
FIX = json.dumps({
    "explanation": "The name is concatenated into the SQL string. A PreparedStatement sends it as data.",
    "evidence_ids": ["CWE-89#mitigation_1"], "imports": [],
    "fixed_method": "public String findEmail(String name) throws SQLException {\n"
                    "    PreparedStatement stmt = conn.prepareStatement(\"SELECT email FROM users WHERE name = ?\");\n"
                    "    stmt.setString(1, name);\n"
                    "    ResultSet rs = stmt.executeQuery();\n"
                    "    return rs.next() ? rs.getString(\"email\") : null;\n}"})
BAD = json.dumps({"explanation": "x", "evidence_ids": ["CWE-89#mitigation_1"], "imports": [],
                  "fixed_method": "public String findEmail(String name) throws SQLException {\n    return undefinedVariable;\n}"})

# 1. happy path: verdict call, then the fix; the verdict's evidence ends up in the citations
llm = MockLLMClient([SUPPORTED, FIX])
out = AgentPipeline(llm, StubRetriever(0.5), REPO).run(finding)
assert out["status"] == "answered", out
assert "+import java.sql.PreparedStatement;" in out["patch"] and "+        stmt.setString(1, name);" in out["patch"]
assert out["agent"]["generation_attempts"] == 1 and out["agent"]["verdict"] == "supported"
assert llm.calls_count == 2 and "Evidence" in llm.prompts[1]

# 2. below the shared threshold: abstain, the LLM is never called
llm = MockLLMClient([])
out = AgentPipeline(llm, StubRetriever(config.MIN_KNOWLEDGE_SIMILARITY - 0.05), REPO).run(finding)
assert out["status"] == "abstained" and llm.calls_count == 0 and out["patch"] is None
assert "similarity" in out["missing_information"][0], out["missing_information"]

# 3. a non-compiling fix is rejected, the retry prompt carries the error, the second answer is accepted
if shutil.which("javac"):
    llm = MockLLMClient([SUPPORTED, BAD, FIX])
    out = AgentPipeline(llm, StubRetriever(0.5), REPO).run(finding)
    assert out["status"] == "answered" and out["agent"]["generation_attempts"] == 2, out["agent"]
    assert "cannot find symbol" in llm.prompts[2]
    assert out["checks"]["compiles"] is True

    # 4. every attempt rejected: abstain with the last error as the reason
    llm = MockLLMClient([SUPPORTED, BAD, BAD])
    out = AgentPipeline(llm, StubRetriever(0.5), REPO).run(finding)
    assert out["status"] == "abstained" and "model gave no acceptable fix" in " ".join(out["missing_information"])

# 5. the verdict says the code is not vulnerable: abstain without generating
REFUTED = json.dumps({"status": "refuted", "reasoning": "already parameterized",
                      "contradicting_evidence_ids": [CodeRetriever(REPO).retrieve(finding)[0].evidence_id]})
llm = MockLLMClient([REFUTED])
out = AgentPipeline(llm, StubRetriever(0.5), REPO).run(finding)
assert out["status"] == "abstained" and llm.calls_count == 1, out["status"]

print("agent pipeline ok")
