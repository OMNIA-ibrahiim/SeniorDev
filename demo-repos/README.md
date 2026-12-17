# demo-repos/

Small sample Java projects (JDK only, no dependencies) for demos and integration tests.
Each project has an `expected.json`: the finding in the corrected contract format
(`docs/dry-run-01-sql-injection.md`, sections 5.4 / 5.6) plus an `expect` block with what a
correct pipeline should find (callers, snippet text, retrieval hits, fix hint).

| Project | Pillar | Problem | Expected knowledge hit |
|---|---|---|---|
| `vuln-sqli` | security | SQL built by string concatenation | CWE-89 |
| `vuln-path-traversal` | security | user file name joined to a base dir | CWE-22 |
| `vuln-cmd-injection` | security | user input in `Runtime.exec` | CWE-78 |
| `vuln-xss` | security | user input written into HTML | CWE-79 |
| `perf-nested-loop` | performance | duplicate check, O(n^2) | PERF-10 / PERF-01 |
| `perf-string-concat` | performance | `String +=` in a loop | PERF-03 |
| `perf-list-contains` | performance | `List.contains` in a loop | PERF-02 |
| `vuln-sqli-orderby` | security | `ORDER BY` column from the user: a `?` placeholder cannot be used, needs an allow-list | CWE-89 / GUIDE-SQLI-02 |
| `vuln-xss-helper` | security | HTML built from two inputs; the project already has `demo.util.HtmlEscaper` in another package | CWE-79 |
| `perf-regex-loop` | performance | `String.matches` recompiles the regex on every iteration | PERF-11 |
| `vuln-false-positive` | security | scanner flags a query that is already a `PreparedStatement`: the pipeline should abstain | CWE-89 |

`vuln-false-positive` has `expect_abstain` in its `expect` block: `run_pipeline.py` counts an abstain as the correct result.
`vuln-xss-helper` checks helper reuse: `HelperRetriever` shows the model `demo.util.HtmlEscaper.escape` as evidence,
and the fix check only passes if the fix calls it (which also needs the import).

The line numbers in `expected.json` were computed from the files. If you edit a Java file, update them.
Larger real-world repos: link them here instead of copying.
