"""Retrieval ablation for the H3 write-up: dense vs lexical vs hybrid, with/without CVE entries,
plus a similarity calibration to choose an abstain threshold.   python modules/rag/tests/eval_ablation.py
Queries live in eval_cases.py (EASY + HARD sets; off-topic incl. near-topic ones).
NOTE: the queries are hand-written; treat the numbers as a smoke test, not a benchmark."""
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dotenv import load_dotenv
load_dotenv()
from src.knowledge.search import hybrid_search
sys.path.insert(0, str(Path(__file__).resolve().parent))
from eval_cases import EASY, HARD, NEAR_OFFTOPIC, OFFTOPIC, is_hit  # noqa: E402

CASES = EASY + HARD
OFFTOPIC = OFFTOPIC + NEAR_OFFTOPIC
KS = (1, 3, 5)


FIX_SECTIONS = ("mitigation", "example", "curated", "owasp")


def run(label, **kw):
    hits = {k: 0 for k in KS}
    fixy = tot = 0
    for q, exp in CASES:
        res = hybrid_search(q, max(KS), **kw)
        for k in KS:
            hits[k] += any(is_hit(h["cwe_id"], h["source_ref"], exp) for h in res[:k])
        if str(exp).startswith("CWE"):      # security queries: how much of the top 3 can be used to write a fix?
            fixy += sum(1 for h in res[:3] if (h["section"] or "").startswith(FIX_SECTIONS))
            tot += min(3, len(res))
    print(f"{label:<28}" + "".join(f"hit@{k}={hits[k]:>2}/{len(CASES)}  " for k in KS) +
          (f"fix-bearing in top3: {fixy / tot:.0%}" if tot else ""))


print(f"{'setup':<28}results over {len(CASES)} queries")
run("hybrid (all sources)")
run("dense only", mode="dense")
run("lexical only", mode="lexical")
run("hybrid without CVE", kind=["cwe", "pattern"])
run("hybrid CWE + CVE only", kind=["cwe", "cve"])
run("hybrid, no section prior", section_prior=False)
run("hybrid, dense weight 2", dense_weight=2.0)
run("hybrid, dense weight 3", dense_weight=3.0)
run("hybrid + guides only", kind=["guide"])

# like the pipeline: the best similarity among the returned entries, not the fused top-1
best = lambda q: max((h["similarity"] for h in hybrid_search(q, 5)), default=0.0)  # noqa: E731
inn = [best(q) for q, _ in CASES]
off = [best(q) for q in OFFTOPIC]
print(f"\nbest similarity of 5, in-domain: min {min(inn):.3f}  median {statistics.median(inn):.3f}")
print(f"best similarity of 5, off-topic: max {max(off):.3f}")
gap = min(inn) - max(off)
print(f"suggested abstain threshold: {(min(inn) + max(off)) / 2:.3f}" + ("" if gap > 0 else
      "  (WARNING: ranges overlap, similarity alone cannot separate them)"))
