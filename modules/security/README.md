# Security Analysis

Semgrep scanning and the fine-tuned vulnerability classifier. Every changed Java method is classified as
**SECURE, CWE-89 (SQL injection), CWE-79 (XSS), CWE-78 (OS command injection) or CWE-22 (path traversal)**.

- **Model:** fine-tuned GraphCodeBERT; the decision is the argmax over the 5 classes.
- **Input:** the method code, plus the Semgrep findings of that method as context.
- **Not done yet:** reachability filtering (planned in [docs/architecture.md](../../docs/architecture.md)).

- Branch: `module/security`
- Owners: TBD
- Contract: [docs/contracts/security.md](../../docs/contracts/security.md)
- Output format: [docs/OUTPUT_SCHEMA.md](docs/OUTPUT_SCHEMA.md)
- Decisions and history: [docs/HANDOFF.md](docs/HANDOFF.md). What every file does (Arabic): [docs/FILES_GUIDE.md](docs/FILES_GUIDE.md)

## Folders
| folder | what |
|---|---|
| `src/seniordev_sec/` | the only training, evaluation and inference code |
| `tests/` | CPU tests |
| `notebooks/` | empty: the Kaggle notebooks are generated into `kaggle/` (see [notebooks/README.md](notebooks/README.md)) |
| `kaggle/` | the current Kaggle notebooks, built by `scripts/make_notebook.py` |
| `scripts/` | command-line tools: predict, preprocessing, notebook builders, checks |
| `docs/` | decisions, how-tos, the output schema |
| `results/` | final results and the predict demo |
| `stage1_semgrep/` | the frozen Semgrep rules, the findings, and the stage-1 reference run |
| `third_party/semgrep_integration/` | the team's Semgrep package (used by inference) |
| `label_review/` | manual review of the test labels |

Datasets, the trained model and every file that holds method code from the datasets are not in git
(`.gitignore` in this folder). Where to put them: [data/README.md](../../data/README.md).

## How to run
All commands run from this folder (`modules/security`).
```
python -m pip install -r requirements.txt
python -m pip install semgrep==1.187.0        # the exact version: the model reads its findings
python scripts/predict.py MyFile.java --model final_model --out result.json
python scripts/predict.py methods.json --model final_model --out result.json   # a list of methods (from the diff parser)
```
- The trained model (`final_model/`, ~480 MB) is not in git: download it with the link and steps in
  [data/README.md](../../data/README.md#get-the-trained-model), or rebuild it on Kaggle ([docs/FINAL_MODEL.md](docs/FINAL_MODEL.md)).
- Try it on the demo: `python scripts/predict.py results/demo_sqli_before.java --model final_model --out result.json`
  should give **CWE-89**, and `results/demo_sqli_after.java` (the fixed version) **SECURE**.
- **Exit code 2** means the setup is wrong (Semgrep missing or another version, changed rules, wrong folder); the message says what to fix.
- **From Python:** `from seniordev_sec.inference import Predictor; Predictor("final_model").predict_file("A.java")`.
- **Training** runs on Kaggle only (GPU T4): `python scripts/make_notebook.py --stage <random_v2 | semgrep_v2 | final_model>`.
  The training data is `final_dataset_v2.jsonl`, built by `scripts/preprocess.py` ([docs/PREPROCESSING.md](docs/PREPROCESSING.md)).

## Tests
```
python tests/test_pipeline.py          # fast, runs from a clone
python tests/test_inference.py         # needs Semgrep 1.187.0 and final_dataset_v2.jsonl in this folder
cd third_party/semgrep_integration && python -m pytest -q
```
`verify_stage1.py`, `verify_loop.py` and the notebook tests need the local dataset files and the stage-1 `.npz` results,
which are not in git; the full list is in [docs/FILES_GUIDE.md](docs/FILES_GUIDE.md).

## Results
### Held-out test: 1,282 methods from unseen projects (180 vulnerable). Binary = "not SECURE".

| model | PR-AUC | binary F1 | precision | recall | FPR (secure) | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|
| baseline v2: code only (3 seeds, mean ± std) | 0.267 ± 0.004 | 0.301 ± 0.029 | 0.216 | 0.500 | 0.302 ± 0.055 | 0.638 ± 0.016 |
| final model: code + Semgrep context (seed 1) | 0.270 | 0.312 | 0.224 | 0.511 | 0.289 | 0.640 |

- **Random guess:** PR-AUC 0.140 (the share of vulnerable methods).
- **The final model is a single seed.** Its gain over the baseline is inside the noise floor (F1 noise floor 0.040), so it is **not** a proven improvement.
- **Confusion matrices:** [results/confusion_matrix.csv](results/confusion_matrix.csv) (baseline v2) and [results/confusion_matrix_semgrep_v2_seed1.csv](results/confusion_matrix_semgrep_v2_seed1.csv). The error analysis with code examples (`results/error_analysis.md`) stays local, because it holds dataset code.
- Sources: [docs/V2_RANDOM_AND_SEMGREP.md](docs/V2_RANDOM_AND_SEMGREP.md) and `final_model/compare_semgrep_v2.csv`.

### OWASP Benchmark v1.2 (Java), file level: 1,478 files, 777 vulnerable. Nothing was tuned on it.

| | F1 | recall | FPR (safe files flagged) | OWASP score (recall − FPR) |
|---|---:|---:|---:|---:|
| final model | 0.650 | 0.842 | 0.832 | **0.010** |
| Semgrep alone (any finding) | 0.697 | 0.972 | 0.904 | 0.067 |

**The model flags 83% of the safe files.** On OWASP it barely does better than flagging everything: a score of 0 means no skill. The F1 looks fine only because half the files are vulnerable. Details per CWE are in [results/owasp_eval.md](results/owasp_eval.md).
