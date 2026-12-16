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

The line numbers in `expected.json` were computed from the files. If you edit a Java file, update them.
Larger real-world repos: link them here instead of copying.
