# RAG module: setup

```bash
cp .env.example .env                    # set POSTGRES_PORT (5433 if a local Postgres uses 5432), user, password, db
docker compose up -d db                 # wait until: docker compose ps  ->  healthy
cd modules/rag && python3 -m venv .venv && source .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
cd ../..
./scripts/build_kb.sh                   # migrations, then CWE + CVE + OWASP guides + performance patterns
```

## What `build_kb.sh` does and how long it takes
It empties `kb_entries`, then loads about 1,000 chunks. First run: 15-25 minutes on CPU, mostly
(a) the NVD download (rate limited to one request per ~7 s without a key; set `NVD_API_KEY` in `.env` for about 1 s;
results are cached in `data/cve_cache/`, delete it to refetch) and
(b) embedding on CPU (a few minutes). Later runs reuse the caches and the downloaded model.

| Kind | Source | Where |
|---|---|---|
| `cwe` | MITRE CWE XML: description, mitigations, examples, consequences for CWE-89/79/78/22 (+ a few related CWEs) | `parse_cwe.py` |
| `cve` | NVD, Java-related CVEs, newest 300 per CWE | `fetch_cve.py` |
| `guide` | OWASP Cheat Sheet Series (CC BY-SA 3.0) + ten hand-written Java fix guides | `fetch_guides.py`, `knowledge_data/java_fix_guides.jsonl` |
| `pattern` | performance patterns PERF-01..29 | `knowledge_data/perf_patterns.jsonl` |

## The embedding model: CodeRankEmbed
- Settings live in `src/knowledge/embedding_config.py` (model, 768 dimensions, query prefix).
- The **first** run downloads about 550 MB from the Hugging Face hub; afterwards `load_model()` uses the local copy
  and needs no network. The model ships its own modeling code, so it is loaded with `trust_remote_code=True`
  (that executes code from the model repository). The revision is pinned in `embedding_config.py`; bump it on purpose and rerun `eval_models.py` and the KB build.
- It needs `einops` and **`transformers` < 5**. With transformers 5 it fails with
  `'NomicBertModel' object has no attribute 'get_extended_attention_mask'`: `pip install -r requirements.txt` fixes it.
- The database column is `vector(768)`. An older database (384, bge-small) is upgraded by migration
  `003_embedding_768.sql`, which clears the embeddings, so run `build_kb.sh` (or `load_kb.py`) again afterwards.
- Cosine scores of this model are lower than bge-small's: relevant about 0.3-0.65, off-topic below 0.3.
  The abstain threshold is `MIN_KNOWLEDGE_SIMILARITY` in `src/config.py` (one value for the pipeline and the agent loop).
  After any change of model or knowledge base, re-measure it with `eval_models.py`.

## Checks (from the repo root, venv active)

```bash
python modules/rag/tests/test_embedding_dim.py --model --db  # config, migrations, model output and db column agree (CI runs it without the flags, together with the other no-db tests)
python modules/rag/tests/eval_retrieval.py                 # knowledge retrieval, expects hit@3 = 12/12
python modules/rag/tests/test_pipeline.py                  # fix pipeline, mock LLM, no db
python modules/rag/tests/test_agent.py                     # agent loop pieces, no db
python modules/rag/tests/test_agent_pipeline.py            # agent loop + generator + contract, mock LLM, no db
python modules/rag/tests/test_fix_extras.py                # helper evidence, extra members, confidence, patch applies
python modules/rag/tests/test_contracts.py                 # findings in, contract output out
python modules/rag/tests/test_code_graph.py                # code + call-graph evidence
python modules/rag/tests/test_demo_repos.py --knowledge    # all demo repos end to end
python modules/rag/tests/eval_ablation.py                  # dense / lexical / hybrid / section prior, 50 queries
python modules/rag/tests/eval_models.py --verbose          # bge-small vs CodeRankEmbed, no db (cached embeddings)
python modules/rag/tests/eval_near_topic.py                # out-of-scope findings must be gated or refuted (db + Ollama)
```

Run retrieval on findings:

```bash
python modules/rag/retrieve_cli.py \
  --security demo-repos/vuln-sqli/expected.json --repo demo-repos/vuln-sqli
```
(`expected.json` holds `{"cases": [{"finding": ...}]}`; for real Security/Performance output use their JSON files.)

Set `REPO_ROOT` in `.env` to the checked-out Java project the findings point at.

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| `get_extended_attention_mask` error | transformers 5 installed: `pip install -r requirements.txt` |
| `expected 768 dimensions, not 384` | database still on the old column: apply `infra/db/migrations/003_embedding_768.sql`, reload the KB |
| everything abstains | similarity below `MIN_KNOWLEDGE_SIMILARITY`: is the KB loaded (`select count(embedding) from kb_entries`) and built with the same model? |
| Hugging Face timeouts on every start | only on the very first load; later runs use the local copy (`HF_HUB_OFFLINE=1` forces it) |
| NVD `403`/timeouts | rate limit: wait, rerun (finished CWEs are cached), or set `NVD_API_KEY` |
