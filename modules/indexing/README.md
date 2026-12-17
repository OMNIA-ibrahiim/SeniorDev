# Repository Indexing

Parses each pull request diff into ASTs, a call graph and a data-flow graph, and writes them to Postgres for the other modules.

- Branch: `module/indexing`
- Owners: TBD
- Contract: [docs/contracts/indexing.md](../../docs/contracts/indexing.md)

> Moved here from the earlier `sandrahany00/SeniorDev` repository (branch `Final`, folder `repository_indexing/`),
> unchanged except for the items listed under "Changes made when moving it" at the end.
> Writing to Postgres is not implemented in this code yet: it returns JSON (CLI, `DiffParser`, FastAPI router).

## What it does
## Project structure

```text
modules/indexing/
├── requirements.txt
├── README.md
├── src/repository_indexing/
│   ├── __init__.py, __main__.py
│   ├── api.py                    FastAPI router: POST /api/v1/diff/parse
│   ├── cli.py                    command line
│   ├── git_source.py             git access (diff, archive of the head commit)
│   ├── unified_diff.py           git diff parser
│   ├── parser.py                 DiffParser: changed files -> changed Java methods
│   ├── java_functions.py         brace-based fallback + tree-sitter extractor
│   ├── tree_sitter_parser.py     method/loop metadata
│   ├── models.py                 result dataclasses
│   ├── pipeline.py               optional call graph / reachability / data flow on the head snapshot
│   ├── call_graph.py, extract_call_graph.sc, Reachability.py     Joern call graph + reachability
│   ├── data_flow.py, dataflow/   source-to-sink analysis (Joern; rules in dataflow/config/)
│   └── changed_function_report.py  compact report scoped to changed methods
└── tests/                        pytest + unittest; conftest.py puts src/ on the path
```

## Install

From the repository root:

```bash
python3 -m venv modules/indexing/.venv && source modules/indexing/.venv/bin/activate
pip install -r modules/indexing/requirements.txt
```

`git` must be on `PATH`. The call graph, reachability and data-flow options also need Joern and JDK 21 (see below);
without them those options fail with a clear error and everything else works.

## Run

```bash
PYTHONPATH=modules/indexing/src python -m repository_indexing --repo path/to/repo --base main --head feature-branch
```

Use `--out result.json` to write JSON to a file. Add `--data-flow` to run the
registry-driven source-to-sink analysis on the committed head snapshot. Add
`--reachability` to build the call graph and check whether changed methods can
be reached from `main` methods or detected Spring endpoints. The reachability
report is included in the JSON output. Add `--changed-functions-only` to emit a
compact report scoped to changed methods, with call-site evidence, separate
source/sink/data-flow records, and PreparedStatement construction checks. Use
`--repo-name`, `--pr-number`, and `--pr-title` to include PR metadata. Joern must
be installed and available on `PATH`, or configured with `JOERN_HOME` (the Joern
CLI directory).

The FastAPI router can be mounted in an application:

```python
from fastapi import FastAPI
from repository_indexing.api import router

app = FastAPI()
app.include_router(router)
```

The `POST /api/v1/diff/parse` request takes `repo_path`, `base_sha`, and
`head_sha`; optional pull-request metadata can also be supplied. Set
`include_data_flow: true` to include the source-to-sink report, or
`include_reachability: true` for reachability of changed methods. Joern must be
configured through `JOERN_HOME` or `PATH`.

## Tests

```bash
python -m pytest modules/indexing/tests
```

58 pass without Joern; 3 are skipped (the Joern integration tests need `JOERN_HOME`, and one test is Windows-only).
Tests and sample fixtures are kept under `tests/`; implementation modules are
under `src/repository_indexing/`. The data-flow registry and Joern scripts are
vendored under `src/repository_indexing/dataflow/` so the integration does not
depend on a separate checkout of `DataFlow_implementation_V1`.

## Changes made when moving it
- `requirements.txt` was empty; it now lists the real dependencies.
- `pyproject.toml` (mentioned in the old README) was not in the copied folder; installation is `pip install -r requirements.txt`
  and the code is found through `PYTHONPATH=modules/indexing/src` (CLI) or `tests/conftest.py` (tests). The old `diff-parser` command is not installed.
- `tests/test_joern_integration.py`: removed a personal Windows path (`D:\Downloads\...`); the test is skipped unless `JOERN_HOME` is set.
- Not copied: `__pycache__/` folders, the generated `tests/call_graph/cpg.bin` (nothing reads it) and `SqlInjectionLesson8.java`
  (an unreferenced WebGoat file under GPL-2, which does not fit this repo's MIT license).
- The root-level `api.py`, `main.py` and `seniorDev.cpg` of that repository were compatibility shims and are not needed here.
