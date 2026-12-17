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
1. retrieve knowledge + code + call-graph evidence, plus project helpers (`src/retrieval/helper_retriever.py`: an existing `HtmlEscaper.escape`-style method the fix can reuse);
2. abstain without calling the LLM if the best knowledge similarity is below 0.30 or the method source is missing;
3. ask the LLM for two parts: a small JSON object (explanation, evidence ids, imports) and the fixed method in a ```java block,
   where a new field or helper method may sit before the method (it becomes an "extra member"). Java is deliberately not
   embedded in JSON: a small model escapes quotes badly and cuts the method off. The older single-JSON form is still accepted.
   Mechanical slips are repaired, not rejected: invalid `\d`-style escapes in string literals, a static field written inside
   the method, a project helper used without its import;
4. reject and retry once (the error is shown to the model) if the JSON is invalid, the method does not parse,
   no real evidence id is cited, or the patched file does not compile (`javac` in a temporary copy);
5. drop invented citations, build the unified diff, return the RAG output contract.

Fixes are `unverified`: "compiles" is not "secure". The Sandbox runs the real tests later.
`fix_confidence` is a placeholder heuristic: evidence strength (similarity rescaled between the abstain gate and `STRONG_KNOWLEDGE_SIMILARITY`, so 0.5..1.0)
x share of real citations, x0.85 after a retry, x0.9 if javac was unavailable, 0 if it rejected the patch; capped at 0.95.

## Tests
```bash
python modules/rag/tests/test_pipeline.py      # mock LLM, no db
python modules/rag/tests/test_agent_pipeline.py # agent loop + generator + contract, mock LLM, no db
python modules/rag/tests/test_fix_extras.py     # helper evidence, extra members, confidence, patch applies with git apply
python modules/rag/tests/test_embedding_dim.py  # config / migrations agree (also run in CI)
python modules/rag/tests/test_contracts.py     # no db
python modules/rag/tests/test_code_graph.py    # no db
python modules/rag/tests/test_demo_repos.py [--knowledge]   # --knowledge needs the db
python modules/rag/tests/test_store.py         # needs the db
python modules/rag/tests/eval_ablation.py      # needs the db
python modules/rag/tests/eval_models.py        # embedding model comparison, no db
python modules/rag/tests/eval_near_topic.py    # out-of-scope findings must be gated or refuted (needs db + Ollama)
```
