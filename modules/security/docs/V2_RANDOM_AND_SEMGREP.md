# v2 بعد الضبط: الـ random split، وSemgrep على v2

**الـ baseline v2** هو الـ control من مرحلة D في الضبط ([TUNING_V2.md](TUNING_V2.md)). الإعداد الحالي فضل: lr 1e-5، و6 epochs، و`weights`.
الـ output بتاعه عند المستخدمة في `results.zip` (الفولدر `tune_v2/baseline_v2/`).

| المقياس (test، 3 seeds) | baseline v2 |
|---|---|
| PR-AUC | 0.267 ± 0.004 |
| ROC-AUC | 0.638 ± 0.016 |
| strat AUC | 0.581 ± 0.019 |
| binary F1 | 0.301 ± 0.029 |
| precision / recall | 0.216 / 0.500 |
| FPR (secure) | 0.302 ± 0.055 |
| pair accuracy | 0.481 ± 0.038 |

**الحالة: الـ notebookين لسه ما اتشغّلوش على Kaggle.**

| | الـ random split | Semgrep على v2 |
|---|---|---|
| الـ notebook | `kaggle/seniordev_random_v2.ipynb` | `kaggle/seniordev_semgrep_v2.ipynb` |
| بيتعمل بـ | `python scripts/make_notebook.py --stage random_v2` | `--stage semgrep_v2` |
| بيدرّب | `control` × seeds 1 و2 و3 | `semgrep` بس × seeds 1 و2 و3 |
| الـ Input | الداتا + الكود + output مرحلة D (اختياري، للجدول الأخير) | الداتا + الكود + output مرحلة D (**لازم**) |
| الوقت | 3 runs، حوالي 2.5 ساعة | 3 runs، حوالي 2.5 ساعة |
| بيحفظ بعد كل run | `runs.csv`، و`epochs.csv`، والـ npz | نفس الحاجة |

## النسخ متثبتة زي الـ baseline
الـ notebookين بيعملوا `pip install transformers==5.20.2`، وبيقفوا لو `torch` مش `2.11.0+cu130` أو الـ GPU مش T4. دي نفس نسخ مرحلة D (من الـ Logs)، ومكتوبة في `config.DATASETS['v2']['baseline']`.
لو Kaggle غيّر نسخة torch، لازم تثبّتي الـ environment على بتاع notebook الضبط.

## 1. الـ random split
نفس الـ control بالظبط (نفس الـ recipe، ونفس جملة `semgrep: no finding`)، بس التقسيم من العمود `split_random` (‏`prepare.make_splits(df, R, col='split_random')`). وخطوة 4 وأوزان الطول بتتعمل على train بتاع الـ random split.

**قبل التدريب بيطبع وبيعمل `assert` على:**

| split | SECURE | CWE-89 | CWE-79 | CWE-78 | CWE-22 | الكل | المصاب |
|---|---:|---:|---:|---:|---:|---:|---:|
| train | 8,710 | 328 | 557 | 43 | 370 | 10,008 | 1,298 |
| val | 1,093 | 40 | 72 | 4 | 48 | 1,257 | 164 |
| test | 1,082 | 42 | 68 | 6 | 47 | 1,245 | 163 |

- **pairs بين train وtest: 114** (في الـ project split: صفر).
- ‏1,243 من 1,245 method في الـ test مشروعها موجود في train. ده الـ leakage اللي التجربة بتقيسه، وهو مقصود.
- بصمة الـ chunks بعد خطوة 4: train 12,276، وval 1,646، وtest 1,623 (في `config.DATASETS['v2']['random']`).

**الجدول الأخير** (`random_vs_project.csv`): الـ random split جنب الـ baseline v2: ‏ROC، وPR-AUC، وF1، وprecision، وrecall، وpair accuracy، وstrat AUC، والفرق. **مش مقارنة paired**، لأن الـ test مختلف، فمفيش حكم "real gain". الجدول بيوري الـ random split بينفخ الأرقام قد إيه.

## 2. Semgrep على v2
**نقل الـ findings:** الـ findings بتاعة stage 1 محسوبة على سطور الكود الـ clean (العمود `code_raw` في v2). ‏`context.move_findings` بتنقلها لسطور v2 بالعمود `orig_lines`. وأي finding سطره اتشال في v2 (comment أو annotation أو سطر فاضي) بيضيع.

| | العدد |
|---|---:|
| اتنقلوا | **1,029** |
| ضاعوا (comment / annotation / فاضي) | **0** |
| مش في v2 (الـ method اتشالت لأنها broken) | 2 findings في method واحدة |
| اتنقلوا بس السطر خسر comment في آخره (زي `//NOSONAR`) | 4 |
| methods عليها finding | 658 |

الـ snippet في الـ context بيتاخد من كود v2، يعني من غير الـ comment. وفيه `assert` على الأرقام دي (`config.DATASETS['v2']['semgrep']`).

**الـ control = baseline v2**، ومش بيتدرّب تاني. ‏`eval/baseline.py` بيقراه من output مرحلة D، وبيقف قبل التدريب لو:
- ‏`recipe.json` مش `lr1e-05_ep6`، أو الـ Recipe مختلف
- الـ seeds مش 1 و2 و3
- ‏`sid_val` / `sid_test` مش نفس الـ methods بنفس الترتيب
- المقاييس المحسوبة من الـ npz مش زي `runs.csv`

اتجرّب على الـ output الحقيقي: أكبر فرق 1e-16.
مقاييس الـ control بتتحسب تاني من الـ npz بـ `has_finding` بتاع Semgrep، لأن `pr_auc_no_finding` و`f1_no_finding` بيعتمدوا عليه (كانوا كلهم False في D).

**الجدول النهائي** بنفس شكل stage 1، من غير عمود "old baseline":
- ‏`headline`
- ‏`table.csv`: ‏`report.compare('control', 'semgrep')`. المكسب حقيقي لو أكبر من الـ noise floor **وموجب في كل seed**، على `MAIN_METRICS` بس
- ‏`by_finding.csv`

وكمان `runs_with_baseline.csv` (الـ 6 runs) و`run_info.json`.

## التأكد على الجهاز (من غير GPU ولا تدريب حقيقي)
`python tests/test_v2_notebooks.py` (حوالي 4 دقايق) بيشغّل الـ notebookين من الـ zip على الداتا الحقيقية، بتدريب وهمي وbaseline وهمي:
- نسخ تانية بتوقّف الـ notebook
- أعداد `split_random` والـ 114 pair متطبعين وعليهم assert، ولو اتغيّر سطر واحد في `split_random` بيترفض
- الـ findings: 1,029 / 0 / 1
- ‏Semgrep بيدرّب `semgrep` بس
- ‏baseline بإعداد تاني، أو ترتيب تاني، أو مقاييس متعدّلة، بيترفض
- كل run بيتحفظ لوحده (وقفنا بعد run أو اتنين)
- أعمدة `table.csv` و`by_finding.csv` = بتوع stage 1 من غير العمود القديم
