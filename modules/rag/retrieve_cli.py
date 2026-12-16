"""Run the retrieval half of the RAG module on Security + Performance JSON files.

  python modules/rag/retrieve_cli.py --security sec.json --performance perf.json \
         --repo demo-repos/vuln-sqli --out evidence.json

Prints (or writes) JSON: the merged findings, the method groups, and the evidence for each finding.
"""
import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dotenv import load_dotenv  # noqa: E402

load_dotenv()
from src.contracts.aggregator import aggregate, group_by_method  # noqa: E402
from src.retrieval.retriever import RetrievalOrchestrator  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--security", nargs="*", default=[], help="Security findings JSON file(s)")
    ap.add_argument("--performance", nargs="*", default=[], help="Performance findings JSON file(s)")
    ap.add_argument("--repo", default=os.getenv("REPO_ROOT"), help="checked-out Java repo (default: $REPO_ROOT)")
    ap.add_argument("--out", help="write JSON here instead of printing")
    a = ap.parse_args(argv)
    if not (a.security or a.performance):
        ap.error("give at least one --security or --performance file")

    repo = Path(a.repo) if a.repo else None
    findings = aggregate(*a.security, *a.performance, repo_root=repo)
    orch = RetrievalOrchestrator(repo)
    result = {
        "groups": [{"file": f, "method": m, "finding_ids": [x.finding_id for x in fs]}
                   for (f, m), fs in group_by_method(findings).items()],
        "findings": [{"finding": asdict(f), "evidence": [asdict(e) for e in orch.retrieve(f)]}
                     for f in findings],
    }
    text = json.dumps(result, indent=2)
    if a.out:
        Path(a.out).write_text(text)
        print(f"{len(findings)} findings -> {a.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
