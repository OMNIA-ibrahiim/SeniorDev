import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from knowledge.search import hybrid_search as search

# (query, expected cwe_id or source_ref prefix)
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
]

hits = 0
for q, exp in CASES:
    res = search(q, k=3)
    ok = any((r["cwe_id"] == exp) or r["source_ref"].startswith(exp) for r in res)
    hits += ok
    print("OK  " if ok else "MISS", q, "->", [r["source_ref"] for r in res])
print(f"hit@3 = {hits}/{len(CASES)}")
