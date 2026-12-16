"""Hybrid (dense + lexical) search over kb_entries with reciprocal rank fusion.

hybrid_search(q, k, cwe_id=None, kind=None, mode="hybrid")
  kind: None, one kind ('cwe' | 'cve' | 'pattern') or a list of kinds
  mode: 'hybrid' | 'dense' | 'lexical'   (single modes exist for ablation studies)
Each hit has 'score' (RRF, rank based) and 'similarity' (absolute cosine, 0..1 for normalized vectors).
"""
import re
import sys
from typing import List, Optional, Union

from sentence_transformers import SentenceTransformer
from .load_kb import connect, MODEL

QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
_model = None

_FILTER = "(%s::text IS NULL OR cwe_id = %s) AND (%s::text[] IS NULL OR kind = ANY(%s::text[]))"


def _embed(q):
    global _model
    if _model is None:
        _model = SentenceTransformer(MODEL)
    return _model.encode(QUERY_PREFIX + q, normalize_embeddings=True)


def _kinds(kind: Union[None, str, List[str]]) -> Optional[List[str]]:
    if kind is None:
        return None
    return [kind] if isinstance(kind, str) else list(kind)


def dense(cur, q, k, cwe_id=None, kind=None, vec=None):
    vec = _embed(q) if vec is None else vec
    ks = _kinds(kind)
    cur.execute(
        f"""SELECT source_ref FROM kb_entries
            WHERE embedding IS NOT NULL AND {_FILTER}
            ORDER BY embedding <=> %s LIMIT %s""",
        (cwe_id, cwe_id, ks, ks, vec, k),
    )
    return [r[0] for r in cur.fetchall()]


def lexical(cur, q, k, cwe_id=None, kind=None):
    terms = [t for t in re.findall(r"[A-Za-z0-9_]+", q) if len(t) > 2]
    if not terms:
        return []
    ks = _kinds(kind)
    cur.execute(
        f"""SELECT source_ref FROM kb_entries, to_tsquery('english', %s) AS tq
            WHERE tsv @@ tq AND {_FILTER}
            ORDER BY ts_rank_cd(tsv, tq) DESC LIMIT %s""",
        (" | ".join(dict.fromkeys(terms)), cwe_id, cwe_id, ks, ks, k),
    )
    return [r[0] for r in cur.fetchall()]


def hybrid_search(q, k=5, cwe_id=None, kind=None, pool=20, rrf_k=60, mode="hybrid"):
    vec = _embed(q)
    with connect() as conn, conn.cursor() as cur:
        rankings = []
        if mode in ("hybrid", "dense"):
            rankings.append(dense(cur, q, pool, cwe_id, kind, vec))
        if mode in ("hybrid", "lexical"):
            rankings.append(lexical(cur, q, pool, cwe_id, kind))
        score = {}
        for ranked in rankings:
            for i, ref in enumerate(ranked):
                score[ref] = score.get(ref, 0) + 1 / (rrf_k + i + 1)
        top = sorted(score, key=score.get, reverse=True)[:k]
        if not top:
            return []
        cur.execute(
            """SELECT source_ref, cwe_id, title, text, kind, 1 - (embedding <=> %s)
               FROM kb_entries WHERE source_ref = ANY(%s)""",
            (vec, top),
        )
        rows = {r[0]: r for r in cur.fetchall()}
    return [
        {"source_ref": r, "cwe_id": rows[r][1], "title": rows[r][2], "text": rows[r][3],
         "kind": rows[r][4], "score": round(score[r], 4), "similarity": round(float(rows[r][5]), 4)}
        for r in top
    ]


if __name__ == "__main__":
    for h in hybrid_search(" ".join(sys.argv[1:])):
        print(h["score"], h["similarity"], h["source_ref"], "|", (h["title"] or "")[:50])
