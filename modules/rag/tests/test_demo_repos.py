"""Check every demo repo against its expected.json.
  python modules/rag/tests/test_demo_repos.py              # code + call graph (no database)
  python modules/rag/tests/test_demo_repos.py --knowledge  # also knowledge retrieval (needs the db)
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from src.contracts.aggregator import aggregate
from src.retrieval.code_retriever import CodeRetriever
from src.retrieval.graph_retriever import GraphRetriever
from src.retrieval.java_source import _PARSER

DEMO = HERE.parents[2] / "demo-repos"
with_knowledge = "--knowledge" in sys.argv
if with_knowledge:
    from dotenv import load_dotenv
    load_dotenv()
    from src.retrieval.retriever import RetrievalOrchestrator

fails, n = [], 0
for exp_file in sorted(DEMO.glob("*/expected.json")):
    proj = exp_file.parent
    for java in proj.rglob("*.java"):
        if _PARSER.parse(java.read_bytes()).root_node.has_error:
            fails.append(f"{proj.name}: {java.name} has Java syntax errors")
    if len(aggregate(exp_file)) != len(json.loads(exp_file.read_text())["cases"]):
        fails.append(f"{proj.name}: expected.json cannot be loaded directly as a findings file")
    for case in json.loads(exp_file.read_text())["cases"]:
        n += 1
        f = aggregate(case["finding"], repo_root=proj)[0]
        ex, tag = case["expect"], f"{proj.name}/{f.finding_id}"
        if ex["snippet_contains"] not in f.code_snippet:
            fails.append(f"{tag}: snippet lacks {ex['snippet_contains']!r}")
        code = CodeRetriever(proj).retrieve(f)
        if not code or not (code[0].line_start <= f.line_number and (f.line_end or 0) <= code[0].line_end):
            fails.append(f"{tag}: code evidence does not cover lines {f.line_number}-{f.line_end}")
        ids = [e.evidence_id for e in GraphRetriever(proj).retrieve(f)]
        for c in ex["callers"]:
            if f"graph:caller:{c}" not in ids:
                fails.append(f"{tag}: caller {c} not found, got {ids}")
        if with_knowledge:
            refs = [e.evidence_id for e in RetrievalOrchestrator(proj).retrieve(f) if e.source == "knowledge"][:5]
            if not any(r.startswith(p) for r in refs for p in ex["retrieval_any_of"]):
                fails.append(f"{tag}: knowledge top5 {refs} has none of {ex['retrieval_any_of']}")
        print("checked", tag)
print("\n".join(["FAIL " + x for x in fails]) or f"demo repos ok ({n} cases{', with knowledge' if with_knowledge else ''})")
sys.exit(1 if fails else 0)
