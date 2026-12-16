"""Retrieval ablation for the H3 write-up: dense vs lexical vs hybrid, with/without CVE entries,
plus a similarity calibration to choose an abstain threshold.   python modules/rag/tests/eval_ablation.py
NOTE: the queries are hand-written; treat the numbers as a smoke test, not a benchmark."""
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dotenv import load_dotenv
load_dotenv()
from src.knowledge.search import hybrid_search

CASES = [
    ("user input concatenated into a SQL query string", "CWE-89"),
    ("prepared statements parameterized queries to avoid injection", "CWE-89"),
    ("Statement.executeQuery with request parameter", "CWE-89"),
    ("untrusted data written to HTML response without escaping", "CWE-79"),
    ("reflected script in a web page output encoding", "CWE-79"),
    ("Runtime.exec with user supplied command string", "CWE-78"),
    ("ProcessBuilder shell command built from request input", "CWE-78"),
    ("file path built from user input with ../ sequences", "CWE-22"),
    ("new File(basePath + userInput) escapes the directory", "CWE-22"),
    ("nested loops comparing every pair quadratic", "PERF-"),
    ("string += inside a for loop", "PERF-03"),
    ("list.contains called repeatedly in a loop", "PERF-02"),
    ("SQL injection through string concatenation in a DAO method", "CWE-89"),
    ("directory traversal when serving a file chosen by the user", "CWE-22"),
    ("cross-site scripting in a greeting page", "CWE-79"),
    ("OS command injection in a ping tool", "CWE-78"),
    ("duplicate detection with two nested loops", "PERF-10"),
    ("building a long string with repeated concatenation", "PERF-03"),
]
OFFTOPIC = ["how do I bake sourdough bread", "best hiking trails in the alps",
            "football match results yesterday", "recipe for chocolate cake"]
KS = (1, 3, 5)


def is_hit(h, exp):
    return h["cwe_id"] == exp or h["source_ref"].startswith(exp)


def run(label, **kw):
    hits = {k: 0 for k in KS}
    for q, exp in CASES:
        res = hybrid_search(q, max(KS), **kw)
        for k in KS:
            hits[k] += any(is_hit(h, exp) for h in res[:k])
    print(f"{label:<28}" + "".join(f"hit@{k}={hits[k]:>2}/{len(CASES)}  " for k in KS))


print(f"{'setup':<28}results over {len(CASES)} queries")
run("hybrid (all sources)")
run("dense only", mode="dense")
run("lexical only", mode="lexical")
run("hybrid without CVE", kind=["cwe", "pattern"])
run("hybrid CWE + CVE only", kind=["cwe", "cve"])

inn = [hybrid_search(q, 1)[0]["similarity"] for q, _ in CASES]
off = [hybrid_search(q, 1)[0]["similarity"] for q in OFFTOPIC if hybrid_search(q, 1)]
print(f"\ntop-1 similarity, in-domain: min {min(inn):.3f}  median {statistics.median(inn):.3f}")
print(f"top-1 similarity, off-topic: max {max(off):.3f}")
gap = min(inn) - max(off)
print(f"suggested abstain threshold: {(min(inn) + max(off)) / 2:.3f}" + ("" if gap > 0 else
      "  (WARNING: ranges overlap, similarity alone cannot separate them)"))
