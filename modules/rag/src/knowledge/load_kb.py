"""Embed knowledge chunks (jsonl) and upsert them into kb_entries."""
import json
import os
import sys
import psycopg
from dotenv import load_dotenv

load_dotenv()
from pgvector.psycopg import register_vector
from sentence_transformers import SentenceTransformer

try:   # imported as a module (search.py) or run as a script (build_kb.sh)
    from .embedding_config import DIM, MODEL, QUERY_PREFIX, REVISION, TRUST_REMOTE_CODE  # noqa: F401  (re-exported for search.py)
except ImportError:
    from embedding_config import DIM, MODEL, QUERY_PREFIX, REVISION, TRUST_REMOTE_CODE  # noqa: F401


def load_model():
    """Use the local copy when there is one (no network round trips or timeouts); download only the first time."""
    try:
        return SentenceTransformer(MODEL, trust_remote_code=TRUST_REMOTE_CODE, revision=REVISION, local_files_only=True)
    except Exception:   # not cached yet (OSError / LocalEntryNotFoundError, depending on versions)
        return SentenceTransformer(MODEL, trust_remote_code=TRUST_REMOTE_CODE, revision=REVISION)


def connect():
    conn = psycopg.connect(
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=os.getenv("POSTGRES_PORT", "5433"),
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        dbname=os.environ["POSTGRES_DB"],
    )
    register_vector(conn)
    return conn


def main(path):
    rows = [json.loads(l) for l in open(path) if l.strip()]
    model = load_model()
    texts = [f'{r.get("title","")}. {r["text"]}' for r in rows]
    vecs = model.encode(texts, batch_size=16, normalize_embeddings=True, show_progress_bar=True)
    with connect() as conn, conn.cursor() as cur:
        for r, v in zip(rows, vecs):
            meta = {k: r[k] for k in ("section", "url", "published") if k in r}
            cur.execute(
                """INSERT INTO kb_entries (source_ref, kind, cwe_id, title, text, metadata, embedding)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (source_ref) DO UPDATE SET
                     kind=EXCLUDED.kind, cwe_id=EXCLUDED.cwe_id, title=EXCLUDED.title,
                     text=EXCLUDED.text, metadata=EXCLUDED.metadata, embedding=EXCLUDED.embedding""",
                (r["source_ref"], r["kind"], r.get("cwe_id"), r.get("title"),
                 r["text"], json.dumps(meta), v),
            )
        conn.commit()
    print(f"loaded {len(rows)} rows from {path}")


if __name__ == "__main__":
    main(sys.argv[1])
