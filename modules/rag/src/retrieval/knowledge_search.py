"""Hybrid (dense + lexical) search over kb_entries with reciprocal rank fusion."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from knowledge.load_kb import MODEL, connect  # noqa: E402
from sentence_transformers import SentenceTransformer  # noqa: E402

_QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
_model = None


def _embed(q: str):
    global _model
    if _model is None:
        _model = SentenceTransformer(MODEL)
    return _model.encode(_QUERY_PREFIX + q, normalize_embeddings=True)


def _or_query(q: str) -> str:
    words = [w for w in re.findall(r"[A-Za-z0-9_]+", q.lower()) if len(w) > 2]
    return " | ".join(dict.fromkeys(words)) or "none"


def search(query: str, k: int = 5, kind: str | None = None, cwe_id: str | None = None, pool: int = 20):
    flt, args = "", []
    if kind:
        flt += " AND kind = %s"; args.append(kind)
    if cwe_id:
        flt += " AND cwe_id = %s"; args.append(cwe_id)
    vec = _embed(query)
    with connect() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT source_ref FROM kb_entries WHERE embedding IS NOT NULL{flt} "
                    f"ORDER BY embedding <=> %s LIMIT %s", (*args, vec, pool))
        dense = [r[0] for r in cur.fetchall()]
        cur.execute(f"SELECT source_ref FROM kb_entries WHERE tsv @@ to_tsquery('english', %s){flt} "
                    f"ORDER BY ts_rank(tsv, to_tsquery('english', %s)) DESC LIMIT %s",
                    (_or_query(query), *args, _or_query(query), pool))
        lexical = [r[0] for r in cur.fetchall()]
        scores = {}
        for ranking in (dense, lexical):
            for rank, ref in enumerate(ranking):
                scores[ref] = scores.get(ref, 0.0) + 1.0 / (60 + rank + 1)
        top = sorted(scores, key=scores.get, reverse=True)[:k]
        if not top:
            return []
        cur.execute("SELECT source_ref, kind, cwe_id, title, text FROM kb_entries WHERE source_ref = ANY(%s)", (top,))
        by_ref = {r[0]: r for r in cur.fetchall()}
    return [{"id": ref, "kind": by_ref[ref][1], "cwe_id": by_ref[ref][2], "title": by_ref[ref][3],
             "text": by_ref[ref][4], "source_ref": ref, "score": round(scores[ref], 5)} for ref in top]
