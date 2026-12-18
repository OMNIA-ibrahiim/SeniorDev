"""Build the submission package by copying only: system/ runs the module, reproduce/ shows how the results were made.
Every copy is checked against its source (sha256). .gitignore is not used here, it is only for GitHub.
--replace only rebuilds a folder this script made."""
import argparse
import hashlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARK = '.made_by_make_submission'
IGNORE = shutil.ignore_patterns('__pycache__', '.pytest_cache', '*.pyc', '.ipynb_checkpoints')

SYSTEM = [
    'src',
    'scripts/predict.py',
    'final_model',
    'third_party/semgrep_integration',
    'stage1_semgrep/rules/seniordev_java_wide.yaml',          # frozen rules, checked by the model card
    'requirements.txt',
    'docs/OUTPUT_SCHEMA.md',
    'results/demo_sqli_before.java',
    'results/demo_sqli_before_prediction.json',
    'results/demo_sqli_after.java',
    'results/demo_sqli_after_prediction.json',
    'tests/test_inference.py',
    # test_inference step 3 needs these to compare inference with training
    'final_dataset_v2.jsonl',
    'stage1_semgrep/results/findings.jsonl',
]

REPRODUCE = [
    'final_dataset_v2.jsonl',
    'src',
    'scripts/preprocess.py',
    'scripts/make_notebook.py',
    'scripts/build_kaggle_bundle.py',
    'scripts/make_notebook_jvb.py',
    'scripts/jvb_overlap.py',
    'scripts/jvb_eval.py',
    'scripts/error_analysis.py',
    'stage1_semgrep/results/findings.jsonl',                  # needed to rebuild the code bundle
    'stage1_semgrep/rules/seniordev_java_wide.yaml',
    'kaggle/seniordev_code.zip',
    'kaggle/seniordev_final_model.ipynb',
    'kaggle/seniordev_semgrep_v2.ipynb',
    'kaggle/seniordev_random_v2.ipynb',
    'kaggle/seniordev_jvb_graphcodebert.ipynb',
    'kaggle/jvb_overlap_project.json',
    'results',
    'docs',
    'requirements.txt',
    'label_review/REVIEW_RESULTS.md',
    'label_review/RUBRIC.md',
    'label_review/RUBRIC.sha256',
    'label_review/claude_review.csv',
    'label_review/metrics_without_unrelated.csv',
    'label_review/for_you_20_answers.csv',
    'label_review/calibration/agreement.csv',
    'label_review/calibration/agreement_rule.json',
    'label_review/calibration/sample.csv',
    'label_review/collect.py',
    'label_review/make_your_20.py',
    'label_review/metrics_without_unrelated.py',
]

SYSTEM_README = """# SeniorDev Security Module: run it

Classifies every Java method as SECURE, CWE-89 (SQL injection), CWE-79 (XSS), CWE-78 (OS command injection) or CWE-22 (path traversal).
- **Model:** fine-tuned GraphCodeBERT, with the Semgrep findings of the method as context.
- **Decision:** the argmax over the 5 classes.

## Install (Python 3.12)
```
python -m pip install -r requirements.txt
python -m pip install semgrep==1.187.0
```
Semgrep must be **exactly 1.187.0**: the model was trained on its findings. With another version, no Semgrep, or changed rule files,
`predict.py` stops with a clear message (exit code 2).

## Demo: SQL injection before and after the fix
The same small file twice: `getUser` with the user input concatenated into the query, then the same method with `PreparedStatement` + `setString`. `add` is in both.
```
python scripts/predict.py results/demo_sqli_before.java --model final_model --out before.json
python scripts/predict.py results/demo_sqli_after.java --model final_model --out after.json
```
| file | `getUser` | `add` |
|---|---|---|
| `demo_sqli_before.java` | **CWE-89** (P(CWE-89) 0.994); Semgrep `seniordev-java-sql-injection` at line 8 | SECURE (P(SECURE) 0.969) |
| `demo_sqli_after.java` | **SECURE** (P(SECURE) 0.935); no Semgrep finding | SECURE (P(SECURE) 0.969) |

The expected outputs are `results/demo_sqli_before_prediction.json` and `results/demo_sqli_after_prediction.json`.
This is one hand-written example, not a measurement: on the held-out test the model catches about half of the vulnerable methods.

## Classify your own code
```
python scripts/predict.py MyFile.java --model final_model --out result.json
python scripts/predict.py methods.json --model final_model --out result.json      # a list of methods
```
- **Output:** one JSON object per method: the class, the 5 probabilities and the Semgrep findings. The format is in `docs/OUTPUT_SCHEMA.md`.
- **The score is not calibrated.** Read the class, not the number, as the answer.
- **From Python:**
  ```
  import sys; sys.path.insert(0, 'src')
  from seniordev_sec.inference import Predictor
  Predictor('final_model').predict_file('A.java')
  ```

## Test
```
python tests/test_inference.py
```
- **What it does:** builds a tiny fake model and checks the CLI, the JSON, the error messages and the real Semgrep. It runs on the CPU in about 2-3 minutes.
- **What it needs:** the GraphCodeBERT tokenizer, downloaded once from Hugging Face.
- **Step 3** checks that inference prepares real v2 test methods exactly as training did. It reads `final_dataset_v2.jsonl` and `stage1_semgrep/results/findings.jsonl`, which are here only for that check.

## What is here
| path | what |
|---|---|
| `scripts/predict.py` | the command line |
| `src/seniordev_sec/` | the module code (`inference.py` is the entry point) |
| `final_model/` | the trained model (`model/`), `model_card.json` (how it was trained, its test metrics) |
| `third_party/semgrep_integration/` | the team's Semgrep runner and the frozen community rules |
| `stage1_semgrep/rules/seniordev_java_wide.yaml` | the frozen custom rules |
| `results/demo_sqli_*` | the demo: SQL injection before / after the fix |
"""

REPRODUCE_README = """# SeniorDev Security Module: reproduce the results

Start with `docs/HANDOFF.md`: it lists every decision and result in order. `docs/FILES_GUIDE.md` explains each file.

## Data
- `final_dataset_v2.jsonl` is the only training data.
  - Expected counts: train 10,202 (1,284 vulnerable), val 1,026 (161), test 1,282 (180).
  - Its sha256 is in `src/seniordev_sec/config.py` (`DATASETS['v2']`).
- How v2 was made is in `docs/PREPROCESSING.md` (`scripts/preprocess.py`).
  - Re-running it needs `final_dataset.jsonl` and `final_dataset_clean.jsonl`. Those are not included here.

## Training (Kaggle, GPU T4)
1. Upload `kaggle/seniordev_code.zip` as a Kaggle dataset named `seniordev-code`, and `final_dataset_v2.jsonl` as another.
2. Open a notebook from `kaggle/` and add both as Input.
   - `seniordev_semgrep_v2.ipynb` and `seniordev_random_v2.ipynb` also need the baseline v2 output (`tune_v2/baseline_v2`). See `docs/V2_RANDOM_AND_SEMGREP.md`.
3. Save Version, then Save & Run All (Commit).
   - The notebook stops before training if the data or the counts differ. If the code hash differs it only prints a warning
     (the hash is still recorded in the outputs and in model_card.json).

| notebook | result |
|---|---|
| `seniordev_final_model.ipynb` | the final model (semgrep arm, seed 1), saved for inference (`docs/FINAL_MODEL.md`) |
| `seniordev_semgrep_v2.ipynb` | Semgrep context vs baseline v2, 3 seeds (`docs/V2_RANDOM_AND_SEMGREP.md`) |
| `seniordev_random_v2.ipynb` | the random split vs the project split |
| `seniordev_jvb_graphcodebert.ipynb` | the published JavaVulBench checkpoint on our val/test |

- **The notebooks are generated** by `scripts/make_notebook.py --stage <stage>` and `scripts/make_notebook_jvb.py`.
- **The code bundle in `kaggle/` was built together with the notebooks**, so their code hashes match.
  - Rebuilding the bundle (`scripts/build_kaggle_bundle.py`) also reads `final_dataset_clean.jsonl`, which is not included.

## Results
| file | what |
|---|---|
| `results/confusion_matrix*.csv`, `results/error_analysis.md` | test confusion matrices and examples (`scripts/error_analysis.py`) |
| `results/owasp_eval.*` | the final model on OWASP Benchmark (file level): read the FPR next to the F1 |
| `results/demo_sqli_*`, `results/sample_test_file*` | the inference demos (SQL injection before / after the fix; a real test file) |
| `label_review/REVIEW_RESULTS.md` | review of the 180 vulnerable test labels (rubric: `RUBRIC.md`; verdicts: `claude_review.csv`) |
| `docs/` | every decision, the tuning, the final model and the output schema |

**Rules followed throughout:**
- Nothing is chosen on the test split.
- Every comparison uses 3 seeds and the same split.
- The decision is the argmax.
- No accuracy is reported, because always answering "secure" would already score 0.86.
"""

TOP_README = """# SeniorDev (GP27): Security Module, submission

| folder | for |
|---|---|
| `system/` | **running** the module: install, then `python scripts/predict.py <file.java> --model final_model` (see `system/README.md`) |
| `reproduce/` | **reproducing** the results: data v2, Kaggle notebooks, results, docs, label review (see `reproduce/README.md`) |

`MANIFEST.txt` lists the sha256 of every file. Main result (held-out test, 1,282 methods of unseen projects, 180 vulnerable):

| model | PR-AUC | binary F1 | FPR (secure) |
|---|---:|---:|---:|
| baseline v2, code only (3 seeds) | 0.267 ± 0.004 | 0.301 ± 0.029 | 0.302 ± 0.055 |
| final model, code + Semgrep (seed 1) | 0.270 | 0.312 | 0.289 |

- **Random guess:** PR-AUC 0.140.
- **The final model's gain is inside the noise floor:** it is not a proven improvement.
- **OWASP Benchmark (file level):** F1 0.650, FPR 0.832, OWASP score (recall − FPR) 0.010.
  - The model flags 83% of the safe files.
"""


def sha256(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def copy(rel, dest_root):
    src, dst = ROOT / rel, dest_root / rel
    if not src.exists():
        sys.exit(f'missing in the project: {rel}')
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst, ignore=IGNORE)
    else:
        shutil.copy2(src, dst)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', default=str(ROOT / 'submission'))
    parser.add_argument('--replace', action='store_true', help='rebuild an existing folder made by this script')
    args = parser.parse_args()
    out = Path(args.out).resolve()
    if out.exists():
        if not (args.replace and (out / MARK).exists()):
            sys.exit(f'{out} exists. Use --replace (only for a folder made by this script), or another --out.')
        shutil.rmtree(out)
    out.mkdir(parents=True)
    (out / MARK).write_text('made by scripts/make_submission.py\n', encoding='utf-8')

    for part, items, readme in (('system', SYSTEM, SYSTEM_README), ('reproduce', REPRODUCE, REPRODUCE_README)):
        for rel in items:
            copy(rel, out / part)
        (out / part / 'README.md').write_text(readme, encoding='utf-8')
    (out / 'README.md').write_text(TOP_README, encoding='utf-8')

    # a copy must equal its source
    lines, n_files, size = [], 0, 0
    for path in sorted(out.rglob('*')):
        if not path.is_file() or path.name == MARK or path.name == 'MANIFEST.txt':
            continue
        rel = path.relative_to(out).as_posix()
        digest = sha256(path)
        part_rel = rel.split('/', 1)[1] if '/' in rel else rel
        src = ROOT / part_rel
        if path.name != 'README.md' or part_rel != 'README.md':
            if not src.is_file() or sha256(src) != digest:
                sys.exit(f'copy check failed: {rel}')
        lines.append(f'{digest}  {rel}')
        n_files += 1
        size += path.stat().st_size
    (out / 'MANIFEST.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    for part in ('system', 'reproduce'):
        files = [path for path in (out / part).rglob('*') if path.is_file()]
        print(f'{part}: {len(files)} files, {sum(path.stat().st_size for path in files) / 1e6:.1f} MB')
    print(f'total: {n_files} files, {size / 1e6:.1f} MB -> {out} (every copy checked against its source)')


if __name__ == '__main__':
    main()
