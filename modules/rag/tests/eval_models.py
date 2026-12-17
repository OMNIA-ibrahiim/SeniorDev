"""Compare embedding models on the same knowledge base, without touching the database.

  python modules/rag/tests/eval_models.py                          # bge-small vs CodeRankEmbed
  python modules/rag/tests/eval_models.py --models CodeRankEmbed
  python modules/rag/tests/eval_models.py --set hard --verbose     # list the queries each model misses

Reads the same chunks build_kb.sh loads (data/*.jsonl + modules/rag/knowledge_data/*.jsonl), embeds
them in memory (cached in data/emb_cache/, so a rerun is fast) and ranks by cosine similarity.
Reports hit@1/3/5, MRR, and how well top-1 similarity separates in-domain from off-topic queries,
which is what the abstain threshold in src/config.py depends on. Dense retrieval only: for the
hybrid (dense + lexical) numbers run eval_ablation.py.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from eval_cases import EASY, HARD, NEAR_OFFTOPIC, OFFTOPIC, is_hit  # noqa: E402

ROOT = HERE.parents[2]
MODELS = {
    "bge-small": dict(name="BAAI/bge-small-en-v1.5", prefix="Represent this sentence for searching relevant passages: ", remote=False),
    "CodeRankEmbed": dict(name="nomic-ai/CodeRankEmbed", prefix="Represent this query for searching relevant code: ", remote=True),
}
CHUNK_FILES = [ROOT / "data/cwe_chunks.jsonl", ROOT / "data/cve_chunks.jsonl", ROOT / "data/guide_chunks.jsonl",
               *sorted((HERE.parent / "knowledge_data").glob("*.jsonl"))]


def load_rows():
    rows = []
    for f in CHUNK_FILES:
        if f.exists():
            rows += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    return rows


def embed_docs(model, spec, texts, tag):
    cache = ROOT / "data/emb_cache"
    cache.mkdir(parents=True, exist_ok=True)
    key = hashlib.md5(("\n".join(texts) + spec["name"]).encode()).hexdigest()[:10]
    f = cache / f"{re.sub(r'[^A-Za-z0-9]+', '_', spec['name'])}_{key}.npy"
    if f.exists():
        return np.load(f)
    vecs = model.encode(texts, batch_size=16, normalize_embeddings=True, show_progress_bar=True)
    np.save(f, vecs)
    return vecs


def evaluate(label, spec, rows, cases, verbose):
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer(spec["name"], trust_remote_code=spec["remote"])
    texts = [f'{r.get("title", "")}. {r["text"]}' for r in rows]
    docs = embed_docs(model, spec, texts, label)

    def top(queries):
        q = model.encode([spec["prefix"] + x for x in queries], normalize_embeddings=True)
        sims = q @ docs.T
        return np.argsort(-sims, axis=1), sims

    order, sims = top([q for q, _ in cases])
    ranks, misses = [], []
    for i, (q, exp) in enumerate(cases):
        rank = next((r + 1 for r, j in enumerate(order[i]) if is_hit(rows[j].get("cwe_id"), rows[j]["source_ref"], exp)), None)
        ranks.append(rank)
        if rank is None or rank > 3:
            misses.append((q, exp, rank, rows[order[i][0]]["source_ref"]))
    n = len(cases)
    hit = lambda k: sum(1 for r in ranks if r is not None and r <= k)  # noqa: E731
    mrr = sum(1 / r for r in ranks if r) / n
    inn = np.array([sims[i, order[i][0]] for i in range(n)])
    _, off_sims = top(OFFTOPIC)
    _, near_sims = top(NEAR_OFFTOPIC)
    off, near = off_sims.max(axis=1), near_sims.max(axis=1)

    # best single threshold on top-1 similarity: accept in-domain, reject off-topic and near-off-topic
    neg = np.concatenate([off, near])
    best = max(((np.sum(inn >= t) + np.sum(neg < t)) / (len(inn) + len(neg)), t) for t in np.arange(0.05, 0.9, 0.005))
    print(f"\n== {label}  ({spec['name']}, {len(rows)} chunks, {n} queries)")
    print(f"   hit@1={hit(1)}/{n}  hit@3={hit(3)}/{n}  hit@5={hit(5)}/{n}  MRR={mrr:.3f}")
    print(f"   top-1 similarity  in-domain min {inn.min():.3f} median {np.median(inn):.3f} | "
          f"off-topic max {off.max():.3f} | near-off-topic max {near.max():.3f}")
    print(f"   best single threshold {best[1]:.3f} -> {best[0]:.0%} of queries decided correctly "
          f"(gap min-in-domain minus max-off-topic: {inn.min() - neg.max():+.3f})")
    if verbose:
        for q, exp, rank, got in misses:
            print(f"   miss@3 (rank {rank}): {q[:80]!r} wanted {exp} got {got}")
    return dict(hit1=hit(1), hit3=hit(3), mrr=mrr, threshold=best[1], accuracy=best[0])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", nargs="*", default=list(MODELS), choices=list(MODELS))
    ap.add_argument("--set", choices=["easy", "hard", "all"], default="all")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    cases = {"easy": EASY, "hard": HARD, "all": EASY + HARD}[a.set]
    rows = load_rows()
    print(f"{len(rows)} knowledge chunks, {len(cases)} queries ({a.set}), "
          f"{len(OFFTOPIC)} off-topic + {len(NEAR_OFFTOPIC)} near-off-topic")
    for label in a.models:
        evaluate(label, MODELS[label], rows, cases, a.verbose)


if __name__ == "__main__":
    main()
