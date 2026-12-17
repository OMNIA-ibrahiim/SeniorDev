"""The embedding dimension must be the same in the model config, the migrations and (optionally) the model and database.
Default run needs only the standard library, so CI can run it:  python modules/rag/tests/test_embedding_dim.py
  --model   also load the model and check its output size (downloads it the first time)
  --db      also check the kb_entries.embedding column of the running database (needs .env)
"""
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
from src.knowledge.embedding_config import DIM, MODEL, QUERY_PREFIX, REVISION  # noqa: E402

# 1. the last migration that mentions vector(N) decides the column size
declared = [(f.name, int(m)) for f in sorted((ROOT / "infra/db/migrations").glob("*.sql"))
            for m in re.findall(r"vector\((\d+)\)", f.read_text())]
assert declared, "no vector(N) column found in infra/db/migrations"
assert declared[-1][1] == DIM, f"embedding_config.DIM={DIM} but the migrations end with {declared[-1]} ({declared})"
assert re.search(r"(?m)^\s*DROP INDEX|atttypmod", (ROOT / "infra/db/migrations/003_embedding_768.sql").read_text()), \
    "migration 003 must upgrade an existing database"

# 2. the prefix and model name are what the model card asks for
assert MODEL == "nomic-ai/CodeRankEmbed" and QUERY_PREFIX.startswith("Represent this query for searching relevant code")
assert re.fullmatch(r"[0-9a-f]{40}", REVISION), "REVISION must be a full commit hash, not a branch name"
print(f"config ok: {MODEL}, {DIM}-dim, migrations {[n for n, _ in declared]}")

if "--model" in sys.argv:
    from src.knowledge.load_kb import load_model
    got = load_model().encode(["SELECT 1"], normalize_embeddings=True).shape[1]
    assert got == DIM, f"model outputs {got} dimensions, config says {DIM}"
    print("model output size ok")

if "--db" in sys.argv:
    from dotenv import load_dotenv
    load_dotenv()
    from src.knowledge.load_kb import connect
    with connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT atttypmod FROM pg_attribute WHERE attrelid = 'kb_entries'::regclass AND attname = 'embedding'")
        col = cur.fetchone()[0]
    assert col == DIM, f"database column is vector({col}), config says {DIM}: apply infra/db/migrations/003 and reload the KB"
    print("database column ok")
