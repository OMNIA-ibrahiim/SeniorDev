"""The embedding model and its settings, in one place with no heavy imports (CI reads this file)."""
MODEL = "nomic-ai/CodeRankEmbed"   # 768-dim, 8192-token context; documents need no prefix
DIM = 768                          # must match vector(DIM) in infra/db/migrations (tests/test_embedding_dim.py checks)
QUERY_PREFIX = "Represent this query for searching relevant code: "
REVISION = "3c4b60807d71f79b43f3c4363786d9493691f8b1"   # pinned: the model runs its own code (trust_remote_code),
#                                  so a later upstream commit must not change what we execute. Bump on purpose, then
#                                  rerun tests/eval_models.py and the KB build (embeddings depend on the weights).
TRUST_REMOTE_CODE = True           # the model ships its own modeling code (needs einops, transformers < 5)
