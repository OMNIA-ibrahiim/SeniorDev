"""Run the end-to-end fix pipeline and print a results table.

  python modules/rag/run_pipeline.py --demo                      # all demo-repos/*, real LLM (Ollama)
  python modules/rag/run_pipeline.py --demo --only vuln-sqli
  python modules/rag/run_pipeline.py --demo --no-evidence        # baseline: same LLM, no retrieved evidence
  python modules/rag/run_pipeline.py --demo --agent              # agent loop: evidence verdict, 2nd retrieval round, retries
  python modules/rag/run_pipeline.py --security sec.json --repo path/to/repo

Writes one contract JSON per finding plus results.md into --out (default: pipeline_out/).
"fix check" = the regexes in expected.json -> expect.fix_check (a smoke check, not a security test);
for a demo with fix_check.expect_abstain (a false positive) it is "yes" when the pipeline abstained.
Fixes are never "verified" here; that is the Sandbox's job.
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from dotenv import load_dotenv  # noqa: E402

load_dotenv()
from src.contracts.aggregator import aggregate  # noqa: E402
from src.agent.runner import AgentPipeline  # noqa: E402
from src.llm.ollama_http import OllamaHTTPClient  # noqa: E402
from src.pipeline import FixPipeline  # noqa: E402
from src.retrieval.retriever import RetrievalOrchestrator  # noqa: E402

DEMO = HERE.parents[1] / "demo-repos"


def fix_check(fixed: str, chk: dict):
    if not chk or chk.get("expect_abstain"):
        return None
    return (all(re.search(p, fixed) for p in chk.get("must_match", []))
            and not any(re.search(p, fixed) for p in chk.get("must_not_match", [])))


def jobs(a):
    if a.demo:
        for exp in sorted(DEMO.glob("*/expected.json")):
            if a.only and exp.parent.name not in a.only:
                continue
            for case in json.loads(exp.read_text())["cases"]:
                f = aggregate(case["finding"], repo_root=exp.parent)[0]
                yield exp.parent.name, exp.parent, f, case["expect"].get("fix_check")
    else:
        repo = Path(a.repo) if a.repo else None
        for f in aggregate(*a.security, *a.performance, repo_root=repo):
            yield repo.name if repo else "-", repo, f, None


def yn(v):
    return {True: "yes", False: "no", None: "-"}[v]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--demo", action="store_true", help="run every case in demo-repos/")
    ap.add_argument("--only", nargs="*", help="demo project names to run")
    ap.add_argument("--security", nargs="*", default=[])
    ap.add_argument("--performance", nargs="*", default=[])
    ap.add_argument("--repo")
    ap.add_argument("--model", help="Ollama model (default $OLLAMA_MODEL or qwen2.5-coder:3b)")
    ap.add_argument("--no-evidence", action="store_true", help="baseline: no knowledge evidence, no gate")
    ap.add_argument("--agent", action="store_true", help="use the agent loop instead of the thin pipeline")
    ap.add_argument("--attempts", type=int, default=2)
    ap.add_argument("--out", default="pipeline_out")
    a = ap.parse_args(argv)
    if not (a.demo or a.security or a.performance):
        ap.error("give --demo or --security/--performance with --repo")
    if a.agent and a.no_evidence:
        ap.error("--agent always uses the evidence gate; drop --no-evidence")

    llm = OllamaHTTPClient(model=a.model)
    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    mode = "no evidence (baseline)" if a.no_evidence else "agent loop with RAG evidence" if a.agent else "with RAG evidence"
    rows = [f"Model: {llm.model}, {mode}\n",
            "| Project | Finding | Status | Fix check | Compiles | Attempts | Best sim | Citations (dropped) | Conf | LLM s |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    totals = {"n": 0, "answered": 0, "fix_ok": 0, "compiles": 0}
    for proj, repo, f, chk in jobs(a):
        orch = RetrievalOrchestrator(repo)
        pipe = (AgentPipeline(llm, orch, repo, max_attempts=a.attempts) if a.agent else
                FixPipeline(llm, orch, repo, max_attempts=a.attempts, use_evidence=not a.no_evidence))
        res = pipe.run(f)
        c = res["checks"]
        if chk and chk.get("expect_abstain"):      # false-positive demo: not inventing a change is the right answer
            ok = res["status"] == "abstained"
        else:
            ok = fix_check(res.get("fixed_method") or "", chk) if res["status"] == "answered" else False
        totals["n"] += 1
        totals["answered"] += res["status"] == "answered"
        totals["fix_ok"] += bool(ok)
        totals["compiles"] += bool(c["compiles"]) and res["status"] == "answered"
        (out_dir / f"{f.finding_id}.json").write_text(json.dumps(res, indent=2))
        why = "" if res["status"] == "answered" else f" ({res['missing_information'][0][:60]})"
        rows.append(f"| {proj} | {f.finding_id} | {res['status']}{why} | {yn(ok if chk else None)} | "
                    f"{yn(c['compiles']) if res['status'] == 'answered' else '-'} | {c['attempts']} | "
                    f"{c['best_similarity']:.2f} | {len(c['cited'])} ({len(c['dropped_citations'])}) | "
                    f"{res['fix_confidence']} | {c['llm_seconds']} |")
        print(rows[-1], flush=True)
    rows.append(f"\nAnswered {totals['answered']}/{totals['n']}, patched file compiles {totals['compiles']}/{totals['n']}, "
                f"fix check passed {totals['fix_ok']}/{totals['n']}. Status of every fix: unverified.")
    (out_dir / "results.md").write_text("\n".join(rows) + "\n")
    print("\n".join(rows))
    print(f"\ncontracts + results.md -> {out_dir}/")


if __name__ == "__main__":
    main()
