import re
import sys
from sentence_transformers import SentenceTransformer
from .load_kb import connect, MODEL

QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
_model = None


def _embed(q):
    global _model
    if _model is None:
        _model = SentenceTransformer(MODEL)
    return _model.encode(QUERY_PREFIX + q, normalize_embeddings=True)


def dense(cur, q, k, cwe_id=None, kind=None):
    cur.execute(
        """SELECT source_ref FROM kb_entries
           WHERE (%s::text IS NULL OR cwe_id = %s)
             AND (%s::text IS NULL OR kind = %s)
           ORDER BY embedding <=> %s LIMIT %s""",
        (cwe_id, cwe_id, kind, kind, _embed(q), k),
    )
    return [r[0] for r in cur.fetchall()]


def lexical(cur, q, k, cwe_id=None, kind=None):
    terms = [t for t in re.findall(r"[A-Za-z0-9_]+", q) if len(t) > 2]
    if not terms:
        return []
    cur.execute(
        """SELECT source_ref FROM kb_entries,
                  to_tsquery('english', %s) AS tq
           WHERE tsv @@ tq AND (%s::text IS NULL OR cwe_id = %s)
             AND (%s::text IS NULL OR kind = %s)
           ORDER BY ts_rank_cd(tsv, tq) DESC LIMIT %s""",
        (" | ".join(dict.fromkeys(terms)), cwe_id, cwe_id, kind, kind, k),
    )
    return [r[0] for r in cur.fetchall()]


def hybrid_search(q, k=5, cwe_id=None, kind=None, pool=20, rrf_k=60):
    with connect() as conn, conn.cursor() as cur:
        d = dense(cur, q, pool, cwe_id, kind)
        l = lexical(cur, q, pool, cwe_id, kind)
        score = {}
        for ranked in (d, l):
            for i, ref in enumerate(ranked):
                score[ref] = score.get(ref, 0) + 1 / (rrf_k + i + 1)
        top = sorted(score, key=score.get, reverse=True)[:k]
        if not top:
            return []
        cur.execute(
            "SELECT source_ref, cwe_id, title, text, kind FROM kb_entries WHERE source_ref = ANY(%s)",
            (top,),
        )
        rows = {r[0]: r for r in cur.fetchall()}
    return [
        {"source_ref": r, "cwe_id": rows[r][1], "title": rows[r][2],
         "text": rows[r][3], "kind": rows[r][4], "score": round(score[r], 4)}
        for r in top
    ]


if __name__ == "__main__":
    for h in hybrid_search(" ".join(sys.argv[1:])):
        print(h["score"], h["source_ref"], "|", (h["title"] or "")[:50])
