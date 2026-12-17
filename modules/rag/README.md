# RAG Agent

Finding-centered retrieval, cited explanations and candidate fixes.

- Branch: `module/rag-sandbox`
- Owners: TBD
- Contract: [docs/contracts/rag.md](../../docs/contracts/rag.md)

## Folders
- `src/`
- `tests/`

## How to run
Setup (database, knowledge base): see [SETUP.md](SETUP.md). All commands from the repo root.

```bash
# retrieval only: findings JSON -> evidence per finding
python modules/rag/retrieve_cli.py --security demo-repos/vuln-sqli/expected.json --repo demo-repos/vuln-sqli

# end to end: retrieval -> evidence gate -> LLM fix -> checks -> contract (needs: ollama pull qwen2.5-coder:3b)
python modules/rag/run_pipeline.py --demo                 # all 11 demo repos, writes pipeline_out/results.md
python modules/rag/run_pipeline.py --demo --no-evidence   # baseline: same model, no retrieved evidence
python modules/rag/run_pipeline.py --demo --agent         # agent loop (src/agent/runner.py): evidence verdict, 2nd retrieval round, retries
```

`src/pipeline.py` is the thin end-to-end path (`FixPipeline`); `src/agent/runner.py` (`AgentPipeline`) runs the same
generator (`FixGenerator`) and the same contract output inside the agent loop, with one shared threshold (`src/config.py`).
`FixPipeline` steps:
1. retrieve knowledge + code + call-graph evidence;
2. abstain without calling the LLM if the best knowledge similarity is below 0.30 or the method source is missing;
3. ask the LLM for JSON: explanation, evidence ids, imports, fixed method;
4. reject and retry once (the error is shown to the model) if the JSON is invalid, the method does not parse,
   no real evidence id is cited, or the patched file does not compile (`javac` in a temporary copy);
5. drop invented citations, build the unified diff, return the RAG output contract.

Fixes are `unverified`: "compiles" is not "secure". The Sandbox runs the real tests later.
`fix_confidence` is a placeholder heuristic (evidence similarity x share of real citations, lower after a retry).

## Tests
```bash
python modules/rag/tests/test_pipeline.py      # mock LLM, no db
python modules/rag/tests/test_agent_pipeline.py # agent loop + generator + contract, mock LLM, no db
python modules/rag/tests/test_embedding_dim.py  # config / migrations agree (also run in CI)
python modules/rag/tests/test_contracts.py     # no db
python modules/rag/tests/test_code_graph.py    # no db
python modules/rag/tests/test_demo_repos.py [--knowledge]   # --knowledge needs the db
python modules/rag/tests/test_store.py         # needs the db
python modules/rag/tests/eval_ablation.py      # needs the db
python modules/rag/tests/eval_models.py        # embedding model comparison, no db
```
