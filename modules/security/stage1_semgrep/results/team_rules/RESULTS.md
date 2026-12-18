# Stage 1 — Semgrep alone, on the cleaned dataset (2026-12-12)

Data: `final_dataset_clean.jsonl` = `final_dataset.jsonl` without unit-test code. Same project split.
Numbers from before the cleaning: `seniordev-security-archive/old_results/stage1_before_cleaning/` (outside the project). "Flagged" = at least one finding mapped to our 4 CWEs.
`default` = custom + community rules.

## 1. What was removed (same rule for both labels and all splits)
| split | vulnerable removed | secure removed | total removed | methods left | vulnerable left | secure left |
|---|---:|---:|---:|---:|---:|---:|
| train | 99 | 460 | 559 | 10,226 | 1,298 | 8,928 |
| val | 32 | 263 | 295 | 1,026 | 161 | 865 |
| test | 9 | 51 | 60 | 1,282 | 180 | 1,102 |
| **total** | **140** | **774** | **914** | **12,534** | **1,639** | **10,895** |

Vulnerable methods left, by type:
| split | SQLi | XSS | CmdInj | PathTrav |
|---|---:|---:|---:|---:|
| train | 326 | 567 | 39 | 366 |
| val | 43 | 67 | 7 | 44 |
| test | 43 | 73 | 7 | 57 |

## 2. Coverage (whole dataset, default rules)
| group | methods | flagged |
|---|---:|---:|
| vulnerable | 1,639 | 103 (6.3%) |
| secure (all) | 10,895 | 149 (1.4%) |
| - patched | 1,750 | 68 (3.9%) |
| vulnerable SQLi | 412 | 62 (15.0%) |
| vulnerable XSS | 707 | 8 (1.1%) |
| vulnerable CmdInj | 53 | 1 (1.9%) |
| vulnerable PathTrav | 467 | 32 (6.9%) |

## 3. Semgrep alone on the test split (1,282 methods, 180 vulnerable)
| | TP | FP | FN | precision | recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| **all types, default rules** | 9 | 12 | 171 | 0.429 | 0.050 | **0.090** | 0.011 |
| SQLi | 4 | 2 | 39 | 0.667 | 0.093 | 0.163 | 0.002 |
| XSS | 0 | 0 | 73 | 0.000 | 0.000 | 0.000 | 0.000 |
| CmdInj | 0 | 0 | 7 | 0.000 | 0.000 | 0.000 | 0.000 |
| PathTrav | 5 | 10 | 52 | 0.333 | 0.088 | 0.139 | 0.008 |

## 4. Pairs: vulnerable method vs its fixed version (696 pairs)
| flagged | pairs |
|---|---:|
| neither | 632 |
| only the vulnerable one | 33 |
| both | 28 |
| only the fixed one | 3 |

## 5. Are the rules the reason? (custom rules in three strengths, `archive/stage1_semgrep/code/5_check_rules.py`)
| rules | vulnerable flagged | secure flagged | test precision | test recall | test F1 |
|---|---:|---:|---:|---:|---:|
| as delivered (custom only) | 5.1% | 1.3% | 0.333 | 0.028 | 0.051 |
| any parameter of any method is a source | 12.6% | 4.0% | 0.304 | 0.117 | 0.169 |
| every non-constant sink call | 17.1% | 5.9% | 0.310 | 0.172 | 0.221 |
