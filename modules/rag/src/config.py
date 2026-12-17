# Best knowledge similarity (cosine, CodeRankEmbed) a finding needs before the model is asked for a fix.
# Measured with tests/eval_models.py (50 queries, 821 chunks): in-domain top-1 min 0.33 / median 0.50,
# off-topic max 0.26, near-topic noise (CSRF, bcrypt, other languages) up to 0.37. The best single cut is 0.33.
# 0.30 keeps every in-domain query and rejects all plain off-topic ones; near-topic noise gets through
# and is the job of the evidence verdict (src/reasoning/evidence_checker.py). bge-small was 0.64 / 0.55 / 0.75.
# Re-measure after changing the model or the knowledge base.
MIN_KNOWLEDGE_SIMILARITY = 0.30
STRONG_KNOWLEDGE_SIMILARITY = 0.60   # at or above this the evidence counts as fully strong (see pipeline.confidence)
MAX_RETRIEVAL_ROUNDS = 2
MAX_GENERATION_ATTEMPTS = 2
MAX_AGENT_STEPS = 12
