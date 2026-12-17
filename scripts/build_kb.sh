#!/usr/bin/env bash
# Rebuild the RAG knowledge base from scratch.
# Needs: docker compose db running, .env filled in, modules/rag/.venv active.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a

for f in infra/db/migrations/*.sql; do
  echo "== applying $f"
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" < "$f"
done

# start empty: loading only upserts, so rows from an earlier, different build would otherwise stay
docker compose exec -T db psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "TRUNCATE kb_entries RESTART IDENTITY"

mkdir -p data/raw
[ -f data/raw/cwec_latest.xml.zip ] || curl -fL -o data/raw/cwec_latest.xml.zip https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
unzip -oq data/raw/cwec_latest.xml.zip -d data/raw
CWE_XML=$(ls data/raw/cwec_v*.xml | tail -1)

python modules/rag/src/knowledge/parse_cwe.py "$CWE_XML"
python modules/rag/src/knowledge/fetch_cve.py        # NVD, ~5 min without NVD_API_KEY (cached in data/cve_cache/)
python modules/rag/src/knowledge/fetch_guides.py     # OWASP cheat sheets (cached in data/guide_cache/)
python modules/rag/src/knowledge/load_kb.py data/cwe_chunks.jsonl
python modules/rag/src/knowledge/load_kb.py data/cve_chunks.jsonl
python modules/rag/src/knowledge/load_kb.py data/guide_chunks.jsonl
python modules/rag/src/knowledge/load_kb.py modules/rag/knowledge_data/java_fix_guides.jsonl
python modules/rag/src/knowledge/load_kb.py modules/rag/knowledge_data/perf_patterns.jsonl
python modules/rag/tests/test_embedding_dim.py --db
python modules/rag/tests/eval_retrieval.py
