"""Run from repo root: python modules/rag/tests/test_contracts.py"""
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from src.contracts.aggregator import aggregate, group_by_method, to_finding, FindingFormatError
from src.contracts.result_out import to_contract, citation
from src.models.verdict import AgentResult, Verdict

DEMO, FX = HERE / "fixtures" / "demo", HERE / "fixtures"
fs = aggregate(FX / "security_findings.json", FX / "performance_findings.json", repo_root=DEMO)
print([(f.finding_id, f.source, f.severity, f.method_name) for f in fs])
assert [f.finding_id for f in fs] == ["fnd_142_0007", "fnd_142_0011"], "unreachable one must be dropped; high before medium"
sec, perf = fs
assert sec.finding_type == "sql_injection" and sec.cwe_id == "CWE-89" and sec.method_name == "findUser"
assert "createStatement" in sec.code_snippet
assert "Reachable from UserController.login" in sec.description
assert perf.cwe_id is None and "O(n)" in perf.description and "nested loop" in perf.description
assert "for (int j" in perf.code_snippet
assert aggregate(FX / "security_findings.json", FX / "security_findings.json", repo_root=DEMO) == fs[:1]  # de-dup

extra = to_finding({"finding_id": "x", "pillar": "performance",
        "location": {"file": "src/dao/UserDao.java", "start_line": 13, "symbol": "UserDao.findUser(String)"}})
g = group_by_method(fs + [extra])
assert len(g[("src/dao/UserDao.java", "findUser")]) == 2   # same method, both pillars -> one group

try:
    to_finding({"finding_id": "bad", "pillar": "security", "location": {"file": "a.java"}})
    raise SystemExit("should have raised")
except FindingFormatError as e:
    assert "location.start_line" in str(e), e

fix = ('        PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE name = ?");\n'
       '        stmt.setString(1, name);\n'
       '        ResultSet rs = stmt.executeQuery();')
res = AgentResult("fnd_142_0007", Verdict("supported", "ok", ["CWE-89#mitigation_1", "code:UserDao.java:12-17",
                  "graph:caller:UserController.login", "CVE-2018-20061"]), 0.87,
                  "User input reaches the SQL string. Use a PreparedStatement.", fix)
out = to_contract(res, sec, DEMO)
print(out["patch"])
assert out["status"] == "answered" and out["required_test_ids"] == ["sqli.payload_rejected"]
assert [c["type"] for c in out["citations"]] == ["cwe", "code", "code", "cve"]
assert "@@ -" in out["patch"] and "-        Statement stmt" in out["patch"] and "+        PreparedStatement" in out["patch"]
assert citation("PERF-03") == {"type": "reference", "ref": "PERF-03", "detail": None}

ab = to_contract(AgentResult("fnd_142_0007", Verdict("insufficient", "no", missing_information=["caller"]), 0.2, "", ""), sec, DEMO)
assert ab["status"] == "abstained" and ab["patch"] is None and ab["missing_information"] == ["caller"]
print("contracts ok")
