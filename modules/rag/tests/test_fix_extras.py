"""Helper evidence, extra members, confidence, and "the patch really applies" (mock LLM, no db, no Ollama).
Run from repo root: python modules/rag/tests/test_fix_extras.py"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from src.contracts.aggregator import aggregate
from src.llm.mock_llm_client import MockLLMClient
from src.models.evidence import Evidence
from src.pipeline import Checks, FixPipeline, _fix_java_escapes, confidence
from src.retrieval.code_retriever import CodeRetriever
from src.retrieval.helper_retriever import HelperRetriever

DEMO = HERE.parents[2] / "demo-repos"


def finding_of(project):
    return aggregate(DEMO / project / "expected.json", repo_root=DEMO / project)[0]


class Orch:
    """Stub knowledge + the real code and helper retrievers."""
    def __init__(self, repo, sim=0.5):
        self.repo, self.sim = repo, sim

    def retrieve(self, f):
        return [Evidence("CWE-79#mitigation_0", "knowledge", "Encode output.", relevance_score=1.0, similarity=self.sim),
                Evidence("PERF-11", "knowledge", "Compile the Pattern once.", relevance_score=0.9, similarity=self.sim),
                *CodeRetriever(self.repo).retrieve(f), *HelperRetriever(self.repo).retrieve(f)]


def assert_patch_applies(repo, patch):
    """The unified diff must apply to the original repo with plain `git apply` (what the Sandbox will do)."""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(repo, work)
        (Path(tmp) / "fix.patch").write_text(patch)
        r = subprocess.run(["git", "apply", "--check", "-p1", str(Path(tmp) / "fix.patch")], cwd=work,
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr


# 1. helper evidence: found where it exists, with the fully qualified class to import; none where there is none
f = finding_of("vuln-xss-helper")
helpers = HelperRetriever(DEMO / "vuln-xss-helper").retrieve(f)
assert [h.evidence_id for h in helpers] == ["graph:helper:HtmlEscaper.escape"], [h.evidence_id for h in helpers]
assert "demo.util.HtmlEscaper" in helpers[0].content and "static String escape" in helpers[0].content
assert HelperRetriever(DEMO / "vuln-sqli").retrieve(finding_of("vuln-sqli")) == []
assert HelperRetriever(DEMO / "perf-regex-loop").retrieve(finding_of("perf-regex-loop")) == []   # performance: none

# 2. the model reuses the project helper and imports it: patch has the import, compiles, applies
reuse = json.dumps({"explanation": "author and body are escaped with the project helper before they go into the HTML.",
                    "evidence_ids": ["CWE-79#mitigation_0", "graph:helper:HtmlEscaper.escape"],
                    "imports": ["demo.util.HtmlEscaper"],
                    "fixed_method": "public String render(String author, String body) {\n"
                                    "    return \"<div class=\\\"comment\\\"><b>\" + HtmlEscaper.escape(author) + \"</b><p>\""
                                    " + HtmlEscaper.escape(body) + \"</p></div>\";\n}"})
llm = MockLLMClient([reuse])
repo = DEMO / "vuln-xss-helper"
out = FixPipeline(llm, Orch(repo), repo).run(f)
assert out["status"] == "answered", out
assert "+import demo.util.HtmlEscaper;" in out["patch"] and "HtmlEscaper.escape(body)" in out["patch"]
assert "graph:helper:HtmlEscaper.escape" in llm.prompts[0]          # the model was shown the helper
assert any(c["ref"] == "HtmlEscaper.escape" for c in out["citations"]), out["citations"]
if shutil.which("javac"):
    assert out["checks"]["compiles"] is True
assert_patch_applies(repo, out["patch"])

# 3. extra members: a static Pattern field next to the method (single-method replacement could not do this)
f = finding_of("perf-regex-loop")
repo = DEMO / "perf-regex-loop"
extra = json.dumps({"explanation": "The regex is compiled once into a static field instead of on every iteration.",
                    "evidence_ids": ["PERF-11"], "imports": [],
                    "extra_members": ["private static final Pattern CODE = Pattern.compile(\"[A-Z]{3}-\\\\d{4}\");"],
                    "fixed_method": "public int countValid(List<String> codes) {\n    int valid = 0;\n"
                                    "    for (String code : codes) {\n        if (CODE.matcher(code).matches()) {\n"
                                    "            valid++;\n        }\n    }\n    return valid;\n}"})
out = FixPipeline(MockLLMClient([extra]), Orch(repo), repo).run(f)
assert out["status"] == "answered", out
assert "+    private static final Pattern CODE" in out["patch"] and "+import java.util.regex.Pattern;" in out["patch"], out["patch"]
if shutil.which("javac"):
    assert out["checks"]["compiles"] is True
assert_patch_applies(repo, out["patch"])

# 4. bad extra members are rejected with a reason the model sees, and the retry succeeds
bad = json.loads(extra)
bad["extra_members"] = ["private static final Pattern CODE = ;;; ("]
llm = MockLLMClient([json.dumps(bad), extra])
out = FixPipeline(llm, Orch(repo), repo).run(f)
assert out["status"] == "answered" and out["checks"]["attempts"] == 2
assert "extra_members entry is not a valid Java field" in llm.prompts[1]
many = json.loads(extra)
many["extra_members"] = ["int a;", "int b;", "int c;", "int d;"]
out = FixPipeline(MockLLMClient([json.dumps(many)] * 2), Orch(repo), repo).run(f)
assert out["status"] == "abstained" and "at most 3" in out["missing_information"][0], out["missing_information"]

# 5. confidence: rescaled similarity, capped, lowered by a retry, zero when javac says no
c = lambda **k: confidence(Checks(**{"best_similarity": 0.6, "attempts": 1, "cited": ["x"], "compiles": True, **k}))  # noqa: E731
assert c() == 0.95                                   # strong evidence, clean run: capped, never 1.0
assert c(best_similarity=0.30) == 0.5                # just passed the gate
assert c(best_similarity=0.30) < c(best_similarity=0.45) < c(best_similarity=0.60)
assert c(attempts=2) < c() and c(compiles=None) < c() and c(compiles=False) == 0.0
assert c(cited=["x"], dropped_citations=["y"]) < c()     # an invented citation lowers it
assert confidence(Checks(best_similarity=0.9, attempts=1, compiles=True), use_evidence=False) == 0.5

# 6. JSON-escaped regexes: \d arrives with one backslash; repair it, but never touch a correct literal
assert _fix_java_escapes('Pattern.compile("[A-Z]{3}-\\d{4}")') == 'Pattern.compile("[A-Z]{3}-\\\\d{4}")'
for ok in ['"\\\\d+"', '"line\\n"', '"quote \\" and \\\\"', "'x'", 'String t = "plain";']:
    assert _fix_java_escapes(ok) == ok, ok
assert _fix_java_escapes('"a\\.b" + "c\\sd"') == '"a\\\\.b" + "c\\\\sd"'
raw_regex = json.loads(extra)
raw_regex["extra_members"] = ["private static final Pattern CODE = Pattern.compile(\"[A-Z]{3}-" + chr(92) + "d{4}\");"]
out = FixPipeline(MockLLMClient([json.dumps(raw_regex)]), Orch(repo), repo).run(f)
assert out["status"] == "answered", out["missing_information"]          # javac would have said: illegal escape character
assert "\\\\d{4}" in out["patch"]

# 7. the raw answer of a rejected attempt is kept in the output (why did the model fail?)
out = FixPipeline(MockLLMClient(["not json at all"] * 2), Orch(repo), repo).run(f)
assert out["status"] == "abstained" and out["checks"]["rejected"] == ["not json at all"] * 2

# 8. evidence verdict: knowledge about another weakness is refused without calling the LLM
from src.models.finding import Finding
from src.reasoning.evidence_checker import EvidenceChecker
csrf = Finding("c1", "csrf", "A.java", "post", 5, "no token check", "bank.move(to, amount);", "security", "CWE-352")
off = [Evidence("CWE-89#mitigation_0", "knowledge", "Use prepared statements.", similarity=0.35),
       Evidence("code:A.java:5-9", "code", "void post() {}")]
llm = MockLLMClient([])
v = EvidenceChecker(llm).check(csrf, off)
assert v.status.value == "insufficient_evidence" and "CWE-89" in v.reasoning and llm.calls_count == 0
same = Finding("s1", "sql_injection", "A.java", "q", 5, "concat", "x", "security", "CWE-89")
llm = MockLLMClient([json.dumps({"status": "supported", "reasoning": "ok", "supporting_evidence_ids": ["CWE-89#mitigation_0"]})])
assert EvidenceChecker(llm).check(same, off).status.value == "supported" and llm.calls_count == 1
perf_f = Finding("p1", "time_complexity", "A.java", "m", 5, "loop", "x", "performance")
llm = MockLLMClient([json.dumps({"status": "supported", "reasoning": "ok", "supporting_evidence_ids": ["PERF-02"]})])
assert EvidenceChecker(llm).check(perf_f, [Evidence("PERF-02", "knowledge", "HashSet", similarity=0.5)]).status.value == "supported"

# 9. the output matches the documented RAG contract (docs/contracts/rag.md, Output table) for answered AND abstained
DOC = HERE.parents[2] / "docs" / "contracts" / "rag.md"
table = DOC.read_text().split("## Output", 1)[1].split("## Errors", 1)[0]
documented = {k.strip("` ") for row in re.findall(r"^\|\s*([^|]+?)\s*\|", table, re.M) for k in row.split(",")} - {"Field", "-------"}
documented = {k for k in documented if re.fullmatch(r"[a-z_]+", k)}
assert {"finding_id", "run_id", "status", "explanation", "citations", "fix_summary", "patch", "patch_artifact_id",
        "required_test_ids", "fix_confidence", "missing_information"} <= documented, documented
answered = FixPipeline(MockLLMClient([extra]), Orch(repo), repo).run(f)
abstained = FixPipeline(MockLLMClient([]), Orch(repo, sim=0.1), repo).run(f)
for out in (answered, abstained):
    assert documented <= set(out), f"missing contract fields: {documented - set(out)}"
    assert out["status"] in ("answered", "abstained") and isinstance(out["citations"], list)
    assert isinstance(out["required_test_ids"], list) and 0 <= out["fix_confidence"] <= 1
    assert isinstance(out["missing_information"], list)
    assert all(set(c) == {"type", "ref", "detail"} and c["type"] in ("cwe", "cve", "code", "reference") for c in out["citations"])
assert answered["patch"] and answered["explanation"] and answered["missing_information"] == []
assert abstained["patch"] is None and abstained["explanation"] is None and abstained["missing_information"]

# 10. two-part answers: a small JSON object, then the code in a ```java block (no JSON escaping of Java needed)
def two_part(meta, code, fence="```java"):
    return json.dumps(meta, indent=2) + "\n\n" + fence + "\n" + code + "\n```"


sqli_repo = DEMO / "vuln-sqli"
sqli = finding_of("vuln-sqli")
quotes = ("public String findEmail(String name) throws SQLException {\n"
          "    PreparedStatement stmt = conn.prepareStatement(\"SELECT email FROM users WHERE name = ?\");\n"
          "    stmt.setString(1, name);\n    ResultSet rs = stmt.executeQuery();\n"
          "    return rs.next() ? rs.getString(\"email\") : null;\n}")
meta = {"explanation": "Bind the name instead of concatenating it.", "evidence_ids": ["CWE-79#mitigation_0"], "imports": []}
out = FixPipeline(MockLLMClient([two_part(meta, quotes)]), Orch(sqli_repo), sqli_repo).run(sqli)
assert out["status"] == "answered", out["missing_information"]
assert "+import java.sql.PreparedStatement;" in out["patch"] and 'WHERE name = ?' in out["patch"]
assert_patch_applies(sqli_repo, out["patch"])
fenced_json = "```json\n" + json.dumps(meta) + "\n```\n\n```java\n" + quotes + "\n```"       # json fence first: still finds the java block
assert FixPipeline(MockLLMClient([fenced_json]), Orch(sqli_repo), sqli_repo).run(sqli)["status"] == "answered"

# a field declared next to the method in the code block becomes an extra member
meta = {"explanation": "The regex is compiled once.", "evidence_ids": ["PERF-11"], "imports": []}
block = ("private static final Pattern CODE = Pattern.compile(\"[A-Z]{3}-\\\\d{4}\");\n\n"
         "public int countValid(List<String> codes) {\n    int valid = 0;\n    for (String code : codes) {\n"
         "        if (CODE.matcher(code).matches()) {\n            valid++;\n        }\n    }\n    return valid;\n}")
out = FixPipeline(MockLLMClient([two_part(meta, block)]), Orch(repo), repo).run(f)
assert out["status"] == "answered", out["missing_information"]
assert "+    private static final Pattern CODE" in out["patch"] and "+import java.util.regex.Pattern;" in out["patch"]
assert_patch_applies(repo, out["patch"])

# the same field written INSIDE the method (illegal Java) is moved out
inside = ("public int countValid(List<String> codes) {\n    private static final Pattern CODE = Pattern.compile(\"[A-Z]{3}-\\\\d{4}\");\n"
          "    int valid = 0;\n    for (String code : codes) {\n        if (CODE.matcher(code).matches()) {\n"
          "            valid++;\n        }\n    }\n    return valid;\n}")
out = FixPipeline(MockLLMClient([two_part(meta, inside)]), Orch(repo), repo).run(f)
assert out["status"] == "answered", out["missing_information"]
assert out["checks"]["compiles"] is True and out["checks"]["attempts"] == 1

# a project helper the fix calls is imported even when the model leaves "imports" empty
xss_repo, xss = DEMO / "vuln-xss-helper", finding_of("vuln-xss-helper")
use_helper = ("public String render(String author, String body) {\n"
              "    return \"<div class=\\\"comment\\\"><b>\" + HtmlEscaper.escape(author) + \"</b><p>\" + HtmlEscaper.escape(body) + \"</p></div>\";\n}")
meta = {"explanation": "Escape both values.", "evidence_ids": ["CWE-79#mitigation_0"], "imports": []}
out = FixPipeline(MockLLMClient([two_part(meta, use_helper)]), Orch(xss_repo), xss_repo).run(xss)
assert out["status"] == "answered", out["missing_information"]
assert "+import demo.util.HtmlEscaper;" in out["patch"] and out["checks"]["compiles"] is True

# clear rejections the model can act on
llm = MockLLMClient([json.dumps(meta), two_part(meta, quotes)])
out = FixPipeline(llm, Orch(sqli_repo), sqli_repo).run(sqli)
assert out["status"] == "answered" and "Part 2 is missing" in llm.prompts[1]
wrong = "public void other() {\n}"
llm = MockLLMClient([two_part(meta, wrong), two_part(meta, quotes)])
out = FixPipeline(llm, Orch(sqli_repo), sqli_repo).run(sqli)
assert out["status"] == "answered" and "must contain the method `findEmail`, found ['other']" in llm.prompts[1]
cut = "public String findEmail(String name) throws SQLException {\n    Process p = exec(\"ping \""   # a cut-off method
out = FixPipeline(MockLLMClient([two_part(meta, cut)] * 2), Orch(sqli_repo), sqli_repo).run(sqli)
assert out["status"] == "abstained" and "not valid Java" in out["missing_information"][0]

# a whole file (imports + class + method) in the code block: imports and the method are taken out of it
whole = "import java.sql.SQLException;\n\npublic class UserDao {\n" + quotes + "\n}"
out = FixPipeline(MockLLMClient([two_part(meta, whole)]), Orch(sqli_repo), sqli_repo).run(sqli)
assert out["status"] == "answered" and out["checks"]["compiles"] is not False, out

# 11. a model call that times out is a rejected attempt, not a crash
class Flaky:
    def __init__(self):
        self.calls = 0

    def generate(self, prompt):
        self.calls += 1
        if self.calls == 1:
            raise TimeoutError("read timed out")
        return two_part(meta, quotes)


flaky = Flaky()
meta = {"explanation": "Bind the name.", "evidence_ids": ["CWE-79#mitigation_0"], "imports": []}
out = FixPipeline(flaky, Orch(sqli_repo), sqli_repo).run(sqli)
assert out["status"] == "answered" and flaky.calls == 2 and "model call failed (TimeoutError)" in out["checks"]["errors"][0]

class Down:
    def generate(self, prompt):
        raise ConnectionError("ollama is down")


assert EvidenceChecker(Down()).check(same, off).status.value == "insufficient_evidence"

print("fix extras ok")
