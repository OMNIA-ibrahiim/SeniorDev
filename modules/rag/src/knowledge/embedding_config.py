"""The embedding model and its settings, in one place with no heavy imports (CI reads this file)."""
MODEL = "nomic-ai/CodeRankEmbed"   # 768-dim, 8192-token context; documents need no prefix
DIM = 768                          # must match vector(DIM) in infra/db/migrations (tests/test_embedding_dim.py checks)
QUERY_PREFIX = "Represent this query for searching relevant code: "
TRUST_REMOTE_CODE = True           # the model ships its own modeling code (needs einops, transformers < 5)
