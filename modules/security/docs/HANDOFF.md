# SeniorDev — Security Module: handoff (state as of 2026-12-12, evening)

Read this first. It records every decision taken so far, so work continues from here instead of re-deciding.

## Open points: the user has not decided these yet (2026-12-13)
The text below is the handoff as delivered; these differences were found when it was compared with the old CLAUDE.md and the files.

| # | topic | what this file says | what was found |
|---|---|---|---|
| 1 | chunk stride | 384 | **Decided 2026-12-13: 318** (444-token window, overlap 126), as in the stage-1 notebook; the baseline was trained with it |
| 2 | rule for a real gain | larger than 2 x std | the notebook uses max(2 x std of control, floor from the old baseline); the 0.040 for F1 below is that floor. `src/` does what the notebook does (`NOISE_FLOOR` in `config.py`) |
| 3 | metrics for comparing RQ stages | PR-AUC, pair accuracy | the notebook also gives its verdict on binary F1 (argmax). `src/` does what the notebook does (`MAIN_METRICS` in `config.py`) |
| 4 | Semgrep rules used | wider custom rules | wider custom rules **+ the community Java rules** |
| 6 | path of the cleaning script | `stage1_semgrep/0_remove_test_code.py` | `stage1_semgrep/code/0_remove_test_code.py` |
| 7 | widest rules miss 83.5% | 83.5% | that was before cleaning; on clean data 82.9% (all splits), 82.8% (test) |

## The project in two lines
SeniorDev = AI code review for pull requests with sandbox verification (FCIS ASU graduation project GP27).
This folder = the **security module**: classify every changed Java method into one of 5 classes and measure
how much each added context helps (the research question, RQ).

## Task definition (fixed)
- **Input:** one Java method (changed in a PR). Semgrep findings are added as *context* in stage 1, not as the verdict.
- **Output (5 classes):** `SECURE`, `CWE-89` (SQLi), `CWE-79` (XSS), `CWE-78` (OS command injection), `CWE-22` (path traversal).
- **Child CWEs → parent:** 89 = {89, 564}; 22 = {22, 23, 24, 35, 36}; 79 = {79, 80, 83, 85}; 78 = {78}.
  CVE-2022-44621 and CVE-2021-45456 (Apache Kylin, labelled CWE-77) are CWE-78. Vulnerabilities outside the 4 CWEs are dropped.
- **RQ (binding, from the proposal):** Baseline (code) → + Semgrep → + Call Graph → + Data Flow → + Reachability.
  All stages run on **the same samples, the same split, the same seeds**.

## Dataset (adopted): `final_dataset_clean.jsonl` — 12,534 methods
Built in two steps, both as code:
1. `archive/notebooks/seniordev_final_dataset.ipynb` → `final_dataset.jsonl` (13,448 rows) + `data_card.json`, from
   JavaVulBench v1 + MegaVul (Java) + CVEfixes v1.0.8. Kaggle dataset `seniordev-final-dataset`.
2. `stage1_semgrep/0_remove_test_code.py` → `final_dataset_clean.jsonl` (decided 2026-12-12): drops **914 unit-test
   methods** (140 vulnerable, 774 secure) from **all** splits and both labels. They were labelled "vulnerable" only because
   they changed in the fix commit. Rule (does not look at label or split): file under src/test, src/it, src/androidTest
   (or similar); or in a test/tests/javatests/unittest folder not under src/main; or file name ending Test.java,
   Tests.java, TestCase.java, IT.java not under src/main; or the code has `@Test`. A 20-row sample was checked by eye:
   all test code. The original `final_dataset.jsonl` is kept unchanged.
   Removed from **both** labels on purpose: removing it from the vulnerable side only would teach "test code = secure", a shortcut.

| split (`split`, project-level) | SECURE | CWE-89 | CWE-79 | CWE-78 | CWE-22 | total |
|---|---:|---:|---:|---:|---:|---:|
| train | 8,928 | 326 | 567 | 39 | 366 | 10,226 |
| val | 865 | 43 | 67 | 7 | 44 | 1,026 |
| test | 1,102 | 43 | 73 | 7 | 57 | 1,282 |
| **total** | **10,895** | **412** | **707** | **53** | **467** | **12,534** |

- Test: 1,282 methods, **180 vulnerable**, 31 projects. CWE-78 has only 7 in val and 7 in test → its F1 is unstable.
- Projects after cleaning: **310** (train 250, val **29**, test 31). Before cleaning: 312, val 31. The two missing val projects are
  `scifio` and `scifio/scifio` (6 methods, 1 vulnerable): all their methods came from one file under `src/test/`
  (`DefaultSampleFilesService.java`), so nothing was left of them after removing test code.
- `split` = project split over connected components of (project, CVE): no project and no CVE in two parts. **Main split.**
- `split_random` = method-level random 80/10/10 — **only** to show how much random splits inflate numbers.
- Fields: `sample_id, source, code, is_vulnerable, cls, orig_cwe, cve_id, vulnerable_lines (1-based inside the method),
  pair_id, project, commit_sha, file_path, method_name, start_line, end_line, version, secure_kind, split, split_random`.
- `secure_kind`: `patched` (fixed version — the hardest negative), `same_file`, `same_project`, `random_project`
  (JavaVulBench), `unchanged` (MegaVul).
- Leakage check (Claude Code): 3 projects appear under more than one name in different splits; only one method is
  similar between train and test → split kept.
- **Known gaps (matter only for Joern stages):** JavaVulBench `commit_sha` missing for 68% of its rows; MegaVul has no
  `start_line`; JavaVulBench non-patched negatives have `version = unknown`.
  How to recover them: take the missing `commit_sha` (JavaVulBench non-patched negatives) from the vulnerable sample with the same
  CVE + file; for MegaVul, find the method in the file at the commit.
- Why all three datasets: training on JavaVulBench + MegaVul + CVEfixes together (with v2) gave **+0.042 length-controlled ROC-AUC,
  3/3 seeds**, so the combination was adopted.
- **Limitation: some JavaVulBench `vulnerable_lines` are slightly off** (found 2026-12-13). In 48 of the 139 pairs where the fix changes or
  removes lines, they share no line with what the fix changed; in train (37 such pairs) the distance is mostly 2–3 lines (largest 20). They are only
  used to choose the chunks of long vulnerable methods in **train**: val, test and all metrics do not use them, and both arms get the same chunks.

  | vulnerable methods in train | count |
  |---|---:|
  | all | 1,239 |
  | exposed: JavaVulBench, several chunks, no fixed version to compare with, some chunks dropped | 201 (16%) |
  | could be checked (several chunks + fixed version): wrong chunk kept | 0 of 36 (10 of them with no shared line) |

  The check is small, so a few wrong chunks among the 201 cannot be ruled out; they would weaken the baseline a little, not inflate it. Decision: not
  fixed now, because other chunks would mean training the baseline again. Check the lines in the Joern stage, when the original commits are cloned.
- Label noise remains: any method changed in a fix commit counts as vulnerable. Test code is removed; other wrong labels may remain.

## Training recipe (keep it for every stage)
- GraphCodeBERT (`microsoft/graphcodebert-base`), 5-class head, weighted cross-entropy (class weights from train counts).
- Long methods → overlapping chunks (stride 318). Train: a vulnerable method gives the chunk(s) holding its vulnerable
  lines; a secure method gives all chunks (max 8). Predict: per method, the chunk with the highest P(vulnerable).
- **v2:** drop trivial vulnerable methods (getters/setters/field-assigning constructors) from **train only**; re-weight
  secure train methods so their length distribution matches the vulnerable ones (length alone gave ROC-AUC 0.718).
- **Stabilised:** lr 1e-5, length-weight cap 4, 6 epochs, final model = weights averaged over the last 3 epochs
  (`avg_last3`). Never pick the epoch on validation.
- **Stage-1 input format (now used by every stage):** a short text prefix + code, code budget **444 tokens** per chunk
  (was 510) so both arms have the same room. The baseline arm ("control") gets the constant prefix "no finding".
- 3 seeds for every comparison; a gain is real only if it is larger than 2 × std of the base runs **and** holds on every seed.
- **Decision threshold: keep argmax** (decided 2026-12-12). A threshold chosen on val made test F1 *worse* on all 3 seeds
  (control: 0.291 vs 0.307 with argmax); the chosen thresholds were unstable (0.07 / 0.44 / 0.21). Val is too small and
  noisy to pick a threshold.

## Metrics (agreed)
- **Headline (reports, supervisor):** binary F1, precision, recall, FPR; F1 per CWE; macro-F1.
- **Comparing RQ stages:** PR-AUC, pair accuracy (vulnerable method scored above its own fixed version).
- **Background checks only:** ROC-AUC, length-controlled ROC-AUC. **Never accuracy.** Always saying "secure" scores 0.86 on the test.

## Current baseline = "control" arm of stage 1 (clean data, 3 seeds)
**This is the baseline every next RQ stage is compared with.** Notebook: `stage1_semgrep/kaggle/seniordev_stage1_semgrep.ipynb`.

| metric | baseline (control) | + Semgrep | diff | real gain? |
|---|---|---|---|---|
| binary F1 | 0.307 ± 0.005 | 0.316 ± 0.012 | +0.009 | no (noise 0.040) |
| precision / recall | 0.213 / 0.546 | 0.221 / 0.556 | | |
| FPR | 0.329 ± 0.017 | 0.322 ± 0.031 | −0.008 | no |
| PR-AUC | 0.281 ± 0.013 | 0.281 ± 0.005 | 0.000 | no |
| macro-F1 | 0.377 ± 0.017 | 0.399 ± 0.002 | +0.022 | no (noise 0.034; positive on 3/3 seeds) |
| F1 SQLi / XSS / CmdInj / PathTrav | 0.228 / 0.305 / 0.276 / 0.309 | 0.295 / 0.313 / 0.311 / 0.303 | | SQLi +0.067 not on every seed |
| pair accuracy | 0.492 ± 0.028 | 0.470 ± 0.025 | −0.022 | no |
| ROC-AUC | 0.662 ± 0.006 | 0.662 ± 0.005 | 0.000 | |
| length-controlled ROC-AUC | 0.610 ± 0.003 | 0.616 ± 0.005 | +0.005 | |

Old baseline on the old data (before test-code removal): F1 0.304, PR-AUC 0.265, ROC-AUC 0.649 — not comparable.

**The model cannot tell a vulnerability from its fix:** AUC of vulnerable methods vs their fixed versions is 0.544 ± 0.021 (control) and
0.545 ± 0.010 (+ Semgrep); 0.5 is chance. It was 0.535 in the first run on the old data. Data flow and reachability are the stages
expected to improve this.

Result files (table.csv, runs.csv, epochs.csv, by_finding.csv, 6 npz with val and test probabilities): `stage1_semgrep/results/final/`.

## Random split vs project split (evidence for the supervisor)
The random split inflated the numbers by about 0.13 (ROC-AUC). **This comes from the old data (with test code), the old recipe (before
stabilisation) and one seed for the random split. It will be measured again.**

| metric | project split (3 seeds) | random split (1 seed) |
|---|---|---|
| ROC-AUC | 0.639 ± 0.064 | 0.773 |
| PR-AUC | 0.256 ± 0.066 | 0.345 |
| binary F1 | 0.301 ± 0.031 | 0.418 |
| precision / recall | 0.264 / 0.406 | 0.332 / 0.565 |

## Stage 1 — + Semgrep: done, no measurable gain
- Team package: Semgrep 1.187.0, `rules/seniordev_java.yaml` (4 intra-method taint rules) + community Java rules.
  `cwe_map.py` got the missing children 24, 35, 83, 85 (changed no number).
- Each method wrapped in a class and scanned. Execution checked on known-vulnerable snippets (all 4 CWEs caught).
- **Rules used: wider custom rules** (`seniordev_java_wide.yaml`: taint from any parameter of any method), chosen on
  train/val only. **The team must agree to use the same rules in the pipeline** (open with the team).
- Semgrep alone on test: team rules caught 9 of 180 vulnerable (12 false alarms, F1 0.090); wide rules 21 of 180
  (48 false alarms, F1 0.169). Even the widest variant missed 83.5%. Reason: on real method-level code the source and the
  sink usually sit in different methods. Literature agrees: SAST tools detect ~11–27% of real vulnerabilities even on
  whole projects (Li et al. FSE 2023: 12.7%; Bennett et al. EASE 2024).
- Model result: see table above — no gain beyond noise. On the 69 test methods Semgrep flagged (21 vulnerable) the
  Semgrep arm is better (F1 0.448 → 0.500, FPR 0.743 → 0.667), but the group is tiny; on the 1,213 others nothing changes.
- Reading for the report: method-level Semgrep fires on ~5% of methods, so it cannot move the overall numbers; the
  missing information is outside the method → motivates call graph / data flow stages.

## Paper-setting check on Juliet (comparison only, not a SeniorDev result)
Notebook `seniordev_juliet_paper_setting_v2.ipynb`: GraphCodeBERT, our 4 CWEs, Juliet Java 1.3 control-flow variants
01–22, deduplicated (8,010 → 4,124 methods), random split 80/10/10, 1 seed, long methods keep first + last 255 tokens.
Test 413 methods, 209 vulnerable.
- With Juliet's `bad`/`good` names left in (as papers did): **F1 1.00**.
- Names removed: **F1 0.75** (precision 0.906, recall 0.646); SQLi F1 0.39, the other three 1.00.
- Papers on Juliet Java: Mamede et al. QRS 2022 weighted F1 0.94 (→ 0.44 on 70 real methods); Partenza et al. 2021 F1 0.93
  (→ 0.57 on OWASP SQLi). Comparison doc: https://claude.ai/artifact/K8Dr8t9bdbKDfZSoVvp5Vy
- Planned at the very end: one clean, combined comparison file (model alone, RQ stages, full tool on OWASP vs
  SAST+model papers such as SAST-Genius, ZeroFalse, Trace Gadgets).

## What was tried and rejected (do not redo)
| tried | result |
|---|---|
| Truncate at 512 tokens | lost all vulnerable lines in 11.4% of vulnerable methods → chunks |
| Juliet (synthetic) added to training | no ROC-AUC gain, FPR 0.265 → 0.390 |
| ReposVul | mostly file-level; only 173 function-level fix labels |
| CleanVul | almost no CWE (62 of 22,899 Java rows mappable) |
| VulSifter label filter | precision 0.694 vs 0.677 keeping everything |
| Training on one dataset alone | JavaVulBench ≈ MegaVul; CVEfixes alone flags almost everything (FPR 0.78) |
| Two-stage detector + type classifier | rejected by the team |
| Val-chosen decision threshold | worse on all 3 seeds → argmax kept |

## Data v2: `final_dataset_v2.jsonl` (built 2026-12-13, adopted for every new training, NOT trained yet)
Built by `scripts/preprocess.py` with `src/seniordev_sec/preprocessing.py`; explained in `docs/PREPROCESSING.md`, the quality
check behind it in `docs/DATA_QUALITY.md`. Agreed with the user after the quality check:
- step 2: 24 broken extractions removed from train only (val 5 kept, test 0) -> train 10,202 / 1,284 vulnerable; val and test
  are the same methods in the same order.
- step 3 (all splits, one rule): comments removed (tree-sitter); annotations with no security meaning removed (@Override,
  @Deprecated, @SuppressWarnings, @Nullable, @NonNull, @Nonnull, @CheckForNull, @VisibleForTesting; all others kept, e.g.
  @SqlQuery, @RequestMapping); `\r\n` -> `\n`; trailing spaces and empty lines removed; first line at column 0; the rest
  dedented. Every other Java token is unchanged; `vulnerable_lines` remapped; `code_raw`, `vulnerable_lines_raw`, `orig_lines` kept.
- Why: the format gave away the source and the source the label (source-only guess ROC-AUC 0.724 on test vs model 0.662).
  Source from format alone, on test: CVEfixes ROC 1.000 (clean) -> 0.596 (v2); source macro-F1 0.664 -> 0.366 (guess 0.33).
  Left: CVEfixes never starts with an annotation (its extraction cuts them); 6-8% of the others start with @RequestMapping,
  @GetMapping... (entry points, kept on purpose). Tabs, spacing and line length differ per project (normal).
- Proof: step 1 = final_dataset_clean.jsonl byte for byte; steps 4-6 on it = the stage-1 chunks.
- Config (`config.DATASETS`, `DATA_VERSION = 'v2'`) and rules 3, 4, 6 in CLAUDE.md now point to v2: counts train 10,202 / 1,284,
  val 1,026 / 161, test 1,282 / 180; chunks train 12,476 'f9c41e009ea25965', val 1,345 '3a97d3a0d58d5fe6', test 1,680
  '8a4f2bd8c693cc10'. The clean data stays as `DATASETS['clean']` to reproduce stage 1 (tests, the semgrep notebook).
- **Before any training on v2:** train a new `control` arm on v2 (3 seeds); stage-1 numbers are not comparable with v2.
- **Semgrep on v2: the line numbers in `stage1_semgrep/results/findings.jsonl` are lines of the ORIGINAL code
  (`code_raw`). Before redoing the Semgrep stage on v2, move every finding line to the v2 line with `orig_lines`
  (new line k+1 comes from original line `orig_lines[k]`); a finding on a removed line (comment, annotation, empty) has no
  v2 line. Until then `archive/kaggle/seniordev_semgrep.ipynb` (rebuild: `make_notebook.py --stage semgrep`) uses the clean data.**
- 76 vulnerable methods (68 JavaVulBench, 8 MegaVul) had all their `vulnerable_lines` on comment, annotation or empty
  lines (same problem as the JavaVulBench line limitation above); in train (59) the first chunk is used.
- Forks across splits (liferay-portal, pf4j: 231 test methods) are a limitation; control without them: PR-AUC 0.279 vs 0.281.
- Step 7 class balancing (train only), `Recipe.balance`: 'weights' (default = stage 1, proved identical by tests/verify_loop.py)
  or 'oversample' (repeat small-class chunks up to `oversample_cap` = 4, NOT tuned; then class weights on the new counts;
  v2 train 12,476 -> 17,300 chunks). Choose the cap on val only and compare with control on 3 seeds before using it.

## Tuning on v2 (run on Kaggle; done 2026-12-14): `docs/TUNING_V2.md`
`src/seniordev_sec/model/tune.py` + `archive/kaggle/seniordev_tune_v2.ipynb` (`make_notebook.py --stage tune_v2`). Validation PR-AUC only:
A = lr {1e-5, 2e-5, 3e-5} x epochs {4, 6} (seed 1); B = best of A + oversample / + source balancing (seed 1); C = 2 best + the
current config (lr 1e-5, 6 epochs, weights) on seeds 2-3; a new config is taken only if its mean over 3 seeds > mean(current)
+ 2 x std(current). D = the winner on seeds 1-3 scored on the test = **baseline v2** (rule 4). Phases A-C call
`run_one(..., with_test=False, seal_test=...)`: test probabilities written unscored to `sealed/<run_id>_test.npz`; only
`tune.read_sealed` opens them, and it asserts `decision.json` exists. D uses the winner's sealed files and retrains only a seed
whose file is missing (the D session needs every earlier session's output as Input). `RUNS` picks the runs of a session; every run is saved at once and
later sessions pick them up from their Input. New option `Recipe.source_balance` (off by default, train only).

**Result:** the current config stayed (challenger lr1e-05_ep4: val PR-AUC 0.255 vs threshold 0.271). **Baseline v2** (test, 3 seeds,
all from sealed files): PR-AUC 0.267 ± 0.004, ROC 0.638 ± 0.016, F1 0.301 ± 0.029, pair accuracy 0.481 ± 0.038. Trained with torch
2.11.0+cu130, transformers 5.20.2, T4. Its output is the user's `results.zip` (`tune_v2/baseline_v2/`); checked locally: npz = v2
val/test methods in order, metrics from the npz = runs.csv (1e-16).

## v2: random split and Semgrep (built 2026-12-14, NOT run yet): `docs/V2_RANDOM_AND_SEMGREP.md`
- `kaggle/seniordev_random_v2.ipynb`: the control on `split_random`, seeds 1-3; asserts the class counts, 114 pairs across train
  and test, the chunks; final table next to baseline v2 (unpaired, no verdict).
- `kaggle/seniordev_semgrep_v2.ipynb`: only the semgrep arm, seeds 1-3; control = baseline v2 read by `eval/baseline.py` with every
  check; findings moved with `orig_lines` by `context.move_findings` (1029 moved, 0 lost, 1 method not in v2); tables as stage 1
  without the old-baseline column.
- Both pin torch 2.11.0+cu130 / transformers 5.20.2 / T4 (`config.DATASETS['v2']['baseline']`). Tested by `tests/test_v2_notebooks.py`.

## Final model (built 2026-12-14, NOT run yet): `docs/FINAL_MODEL.md`
`kaggle/seniordev_final_model.ipynb` (`make_notebook.py --stage final_model`): the semgrep arm of semgrep_v2 with ONE seed (the
first of `Recipe.seeds` = 1, fixed before training); `run_one(..., save_model=folder)` saves the averaged model with named labels.
Output `final_model/`: `model/` (weights + tokenizer), `model_card.json` (recipe, seed, code hash, data sha256, labels, exact input
and context format, frozen Semgrep rules with sha256 = `config.SEMGREP`), `metrics.csv`, `epochs.csv`, npz; optional comparison
with semgrep_v2 seed 1 (`report.same_seed`). Checks T4 x2 (`device_count() == 2`; the code uses `cuda:0` only, no DataParallel)
and the data sha256. Code hash f2988d74531c393d (all notebooks rebuilt on it). Inference (not written): `src/seniordev_sec/inference.py`
+ `scripts/predict.py`.

## Label review of the 180 v2 test vulnerable methods (2026-12-14): `label_review/REVIEW_RESULTS.md`
**AI-only review, not yet checked by a human** (the user's blind check of 20 methods, `label_review/for_you_20.md`, is pending;
do not show the per-method verdicts of those 20). Verdicts by reading code + diff + NVD, without predictions
(`claude_review.csv`): real_fix 77, real_elsewhere 32, unrelated 69, unclear 2; CWE looks wrong for 4 methods (3 CVEs).
Per CVE (each CVE once) only 17.9% unrelated: one krail-jpa refactoring commit (CVE-2016-15018) holds 35 methods.
Baseline v2 on the test without the 69 unrelated: ROC 0.638 -> 0.719, recall 0.50 -> 0.62, PR-AUC 0.267 -> 0.234 (prevalence
14.0% -> 9.2%), F1 0.301 -> 0.270. semgrep v2 not computed (not run yet). Dataset and labels unchanged.

label cleaning experiment paused (usage limits), plan approved, resume from label_review/train_val/verdicts/ (the saved batch verdicts are actually in label_review/train_val/batches/batch_NN_subagent.csv; `python label_review/review_progress.py` lists the done ones).

inference done: src/seniordev_sec/inference.py + scripts/predict.py + src/seniordev_sec/cwe_info.json (built by scripts/build_cwe_info.py, examples from train only) + docs/OUTPUT_SCHEMA.md + tests/test_inference.py. inference.py is left out of the Kaggle bundle (code hash unchanged f2988d74531c393d). Not yet run on the real model (final_model not trained/downloaded).

## Next steps (in order)
1. Agree with the team on the Semgrep rule set (wide vs team rules) for the pipeline.
2. Joern pilot on 10 repos (clone at the right commit, build CPG, find each method) → measure how many samples keep
   full context; drop the rest from **all** stages.
3. Stages 2–4: + call graph, + data flow, + reachability (compare with the control baseline above).
4. External check at the end: OWASP Benchmark (full tool: Semgrep + model), CWE-Bench-Java-Extended, Vul4J+.
5. Final combined comparison file with papers.

## Training and evaluation code: `src/seniordev_sec/` (since 2026-12-13)
It is the only copy, ported from the stage-1 notebook. Next notebooks import it from the Kaggle dataset `seniordev-code`
(`scripts/make_notebook.py` builds the zip and the notebook); they stop before training if the counts or the chunks differ (a different code hash only prints a warning and is recorded).

Checked on the whole dataset without a GPU (`tests/verify_stage1.py`, the notebook's own cells are the reference):

| what | result |
|---|---|
| token lengths, weights, chunks (13,631 / 1,522 / 1,812), contexts of both arms | exactly equal |
| class weights, optimizer, schedule, random state, batches of the first epoch (3 seeds x 2 arms) | exactly equal |
| `runs.csv` from the 6 npz | largest difference 1.1e-16 |
| `table.csv`, `by_finding.csv` from the 6 npz | same text |
| the training loop, as text | same statements as the notebook |
| the training loop, executed on a tiny random model (CPU, 2 runs x 24 steps, `tests/verify_loop.py`) | weights equal, largest difference 0.0; GPU mixed precision not tested |

No run has been trained with `src/` yet. The old JavaVulBench-only code (old `src/`, `scripts/01–04`) is outside the project, in `../seniordev-security-archive/old_jvb_pipeline/`:
do not train with it.

## Working agreements with the user
- One step at a time; finish the current step before starting the next.
- Explain in simple Egyptian Arabic with English technical terms; separate facts from assumptions; never invent numbers.
- When a step moves to Claude Code: give the exact settings (model, effort, plan mode) and the exact message to paste.
- Watch for data leakage everywhere.
- Training runs on Kaggle (GPU T4). Run long notebooks with **Save Version → Save & Run All (Commit)**, not Run All in the
  editor (an editor session loses its files when it closes). Check counts inside the uploaded data before spending GPU time.

## Appendix: kept from the old CLAUDE.md
The full old file is `../seniordev-security-archive/old_docs/CLAUDE_old.md`.

### A. Dataset before cleaning (`final_dataset.jsonl`)
| split | total | vulnerable | secure | SQLi | XSS | CmdInj | PathTrav | projects |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| train | 10,785 | 1,397 | 9,388 | 343 | 581 | 57 | 416 | 250 |
| val | 1,321 | 193 | 1,128 | 45 | 79 | 7 | 62 | 31 |
| test | 1,342 | 189 | 1,153 | 45 | 80 | 7 | 57 | 31 |
| **total** | **13,448** | **1,779** | **11,669** | **433** | **740** | **71** | **535** | **312** |

The split was made with a greedy assignment that keeps every class and the number of projects near 80/10/10.

### B. Old baselines (old data with test code, not comparable with the current one)
- **Stabilised recipe, 3 seeds, project test:** ROC-AUC 0.649 ± 0.012 (old recipe 0.639 ± 0.064), PR-AUC 0.265 ± 0.014,
  length-controlled ROC-AUC 0.602 ± 0.014, F1 0.304 ± 0.020, precision 0.221, recall 0.485, FPR 0.280 ± 0.008,
  F1 SQLi/XSS/CmdInj/PathTrav 0.210/0.310/0.267/0.292, pair accuracy 0.458, AUC vs fixed version 0.531.
  Noise floor (2 x std): ~0.025 ROC-AUC, ~0.028 PR-AUC. Notebook: `archive/notebooks/seniordev_stable_training.ipynb`.
- **First run, before stabilisation (project split, 3 seeds):** F1 SQLi/XSS/CmdInj/PathTrav 0.137/0.326/0.287/0.307, CWE accuracy on
  detected 0.964, pair accuracy 0.473, AUC vs fixed version 0.535, AUC vs other projects 0.76.
- **Why the epoch is never picked on validation:** val PR-AUC was flat and noisy (0.18-0.23) and picked epoch 1 twice, which
  collapsed the run.
- **Seed ensemble** (average of the 3 seeds) was slightly better (ROC-AUC 0.656, F1 0.313); optional, 3x inference cost.

### C. Team Semgrep package (`third_party/semgrep_integration/`)
- Two rule sources: `rules/seniordev_java.yaml` (4 custom taint rules, one per CWE, intra-method) + bundled community Java rules
  (`semgrep-community-rules/java`). Default = both. `normalize.py` keeps only the 4 CWEs and merges duplicate matches (`also_matched_by`).
- Its own OWASP Benchmark Java 1.2 results (1,478 cases, 4 categories):

| rules | precision | recall | FPR | F1 |
|---|---:|---:|---:|---:|
| custom + community | 0.573 | 0.933 | 0.770 | 0.710 |
| custom only | 0.596 | 0.739 | 0.555 | 0.660 |

  FPR per category (combined): CmdInj 0.92, PathTrav 0.90, SQLi 0.78, XSS 0.59.

### D. How the wider Semgrep rules were chosen (train + val only)
Train+val F1 went from 0.111 (team rules) to 0.192 (any parameter of any method as a taint source). The team package's own rules
are unchanged. Results with the team rules: `stage1_semgrep/results/team_rules/`; all tables: `stage1_semgrep/results/RESULTS.md`.

### E. Small details
- CleanVul: besides the 62 mappable rows, 169 could be mapped by commit-message keywords, but these are noisy.
- The VulSifter label filter used Qwen2.5-Coder-7B.
- Kaggle limit: about 30 GPU hours per week.
