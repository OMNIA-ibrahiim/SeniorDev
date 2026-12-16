# RAG module: setup

```bash
cp .env.example .env                    # set POSTGRES_PORT (5433 if a local Postgres uses 5432), user, password, db
docker compose up -d db                 # wait until: docker compose ps  ->  healthy
cd modules/rag && python3 -m venv .venv && source .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
cd ../..
./scripts/build_kb.sh                   # migrations, CWE + CVE + performance patterns, retrieval check (about 5 min)
```

Checks (from the repo root, venv active):

```bash
python modules/rag/tests/eval_retrieval.py                 # knowledge retrieval, expects hit@3 = 12/12
python modules/rag/tests/test_contracts.py                 # findings in, contract output out
python modules/rag/tests/test_code_graph.py                # code + call-graph evidence
python modules/rag/tests/test_demo_repos.py --knowledge    # all demo repos end to end
python modules/rag/tests/eval_ablation.py                  # dense / lexical / hybrid comparison
```

Run retrieval on findings:

```bash
python modules/rag/retrieve_cli.py \
  --security demo-repos/vuln-sqli/expected.json --repo demo-repos/vuln-sqli
```
(`expected.json` holds `{"cases": [{"finding": ...}]}`; for real Security/Performance output use their JSON files.)

Set `REPO_ROOT` in `.env` to the checked-out Java project the findings point at.
