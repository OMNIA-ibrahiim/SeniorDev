# Contract: RAG Agent

**Owner:** @OMNIA-ibrahiim (retrieval, data, contract I/O), @Bassmala-Abood (agent loop, generator) <!-- check handles -->
**Status:** Draft (follows docs/dry-run-01-sql-injection.md, sections 5.6 and 5.7; not yet agreed with Security, Performance and Sandbox owners)

## Purpose
For each confirmed finding, retrieve evidence, explain the problem with typed citations, and propose a fix as a unified diff, or abstain when the evidence is insufficient.

## Input
One finding per call, the same envelope for both pillars (sections 5.4 and 5.6). The module reads it from Postgres or a JSON file.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `finding_id` | string | yes | Unique id minted by the producing module, e.g. `fnd_142_0007` |
| `pillar` | `security` \| `performance` | yes | Decides which knowledge is searched (CWE/CVE vs performance patterns) |
| `status` | string | no | `filtered_unreachable` and `false_positive` are skipped; `detected` and `confirmed` are processed |
| `run_id` | string | no | Analysis run, copied to the output |
| `location.file` | string | yes | Path relative to the repo root |
| `location.start_line` / `end_line` | int | yes / no | Flagged region (`end_line` defaults to `start_line`) |
| `location.symbol` | string | no | e.g. `UserDao.findUser(String)`; the method name is taken from it |
| `severity` | string | no | `critical` \| `high` \| `medium` \| `low`; used to order processing |
| `classifier_confidence` | number | no | Producer confidence, kept in `details` |
| `details` (security) | object | yes | `type`, `cwe`, `rule_id`, `reachability{reachable, entry_point, path}` |
| `details` (performance) | object | yes | `before`, `after`, `regression`, `cost_driver` |

The checked-out repository is read from `$REPO_ROOT` (code and call-graph evidence, `code_snippet`).

## Output
One object per `finding_id` (section 5.7).

| Field | Type | Description |
|-------|------|-------------|
| `finding_id`, `run_id` | string | Copied from the input |
| `status` | `answered` \| `abstained` | `abstained` when the evidence is insufficient |
| `explanation` | string \| null | Explanation grounded in the evidence |
| `citations` | list | `{type: cwe\|cve\|code\|reference, ref, detail}` |
| `fix_summary` | string \| null | One sentence |
| `patch` | string \| null | Unified diff against the original file; applies with `git apply -p1` from the repo root (checked in `tests/test_fix_extras.py`) |
| `patch_artifact_id` | string \| null | Filled once the artifacts table exists |
| `required_test_ids` | list of string | Ids from the Sandbox test catalog (proposed names, to be confirmed) |
| `fix_confidence` | number | Confidence in the fix (0..1) |
| `missing_information` | list of string | What was missing, when abstained |

## Errors
| Condition | Behavior |
|-----------|----------|
| Required input field missing, unknown `pillar` | `FindingFormatError` naming the finding and the field; other findings are still processed |
| `REPO_ROOT` unset, or the file does not exist | Code and graph evidence are omitted; knowledge evidence is still returned |
| A retriever raises | Logged and skipped; the agent continues with the remaining evidence |
| No sufficient evidence after the allowed retries | `status: abstained`, no patch |
| Database unreachable | Retrieval fails with the connection error |

## Example

    { "input": { "finding_id": "fnd_142_0007", "pillar": "security",
                 "location": { "file": "src/dao/UserDao.java", "start_line": 13, "end_line": 15 },
                 "details": { "type": "SQL Injection", "cwe": "CWE-89" } },
      "output": { "finding_id": "fnd_142_0007", "status": "answered",
                  "citations": [ { "type": "cwe", "ref": "CWE-89", "detail": "mitigation_1" } ],
                  "patch": "--- a/src/dao/UserDao.java\n+++ b/src/dao/UserDao.java\n@@ ...",
                  "required_test_ids": ["sqli.payload_rejected"], "fix_confidence": 0.87 } }

## Depends on / consumed by
- Receives from: Security and Performance (findings); the Sandbox (finding verdict, later)
- Sends to: Sandbox (`verify_patch`, later); Dashboard / Result Aggregator
- Open points: verification is out of scope for now, so results stay `unverified`; test ids and the findings schema need sign-off from their owners.

Draft interfaces: docs/dry-run-01-sql-injection.md (section 5).
