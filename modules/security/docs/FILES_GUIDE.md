# دليل الملفات: كل حاجة في الفولدر الرئيسي بتعمل إيه، وإمتى تستخدميها

كل الأوامر بتتشغّل من الفولدر الرئيسي للمشروع. الحاجات القديمة اتنقلت لـ `archive/` (آخر الصفحة).

## 1) الكود (`src/seniordev_sec/`): ده الكود الوحيد للتدريب والتقييم والـ inference
| الملف | بيعمل إيه / إمتى تستخدميه |
|---|---|
| `config.py` | كل الثوابت: الـ 5 labels، والأعداد المتوقعة لكل split (`DATASETS`)، والـ recipe، والـ noise floor. ارجعيله لو عايزة تعرفي أي رقم ثابت جه منين. |
| `data/load.py` | بيقرا الـ dataset ويقف لو الأعداد غلط (rule 6). أي script بيقرا الداتا بيعدّي عليه. |
| `data/prepare.py` | حاجات بتتعمل على الـ train بس (طول الـ tokens، الـ methods التافهة). |
| `data/chunking.py` | بيقطّع الـ method الطويلة لـ chunks بطول 444 token (stride 318). |
| `context.py` | النص اللي بيتحط قبل الكود: `control` (مفيش)، و`semgrep` (الـ findings). أي RQ stage جديدة بتبقى function هنا. |
| `preprocessing.py` | تنضيف الكود اللي عمل `final_dataset_v2.jsonl` (شيل الـ comments والـ annotations والمسافات). |
| `model/train.py` | تدريب arm واحد بـ seed واحد (`run_one`)، ومتوسط آخر 3 epochs. |
| `model/tune.py` | الضبط على v2 (مرحلة A-D). خلص، والـ control بتاع D هو الـ baseline v2. |
| `eval/metrics.py` | كل المقاييس بتاعة run واحدة (PR-AUC وF1 وFPR...)، من غير accuracy. |
| `eval/report.py` | الجداول: mean ± std، والمقارنة الـ paired مع الـ noise floor، والـ reference table. |
| `eval/baseline.py` | بيقرا الـ baseline v2 من output الضبط، ويتأكد إنه نفس الـ methods بنفس الترتيب. |
| `inference.py` | الـ `Predictor`: بياخد ملف Java ويطلّع JSON (الـ schema في `docs/OUTPUT_SCHEMA.md`). الفريق بيستخدمه. |
| `cwe_info.json` | اسم ووصف ولينك MITRE لكل CWE، وبيتحط في الـ output. بيتعمل بـ `scripts/build_cwe_info.py`. |

## 2) الـ scripts (`scripts/`)
| الملف | بيعمل إيه / إمتى تستخدميه |
|---|---|
| `predict.py` | **أهم واحد للفريق**: `python scripts/predict.py A.java --model final_model --out result.json`. |
| `make_notebook.py` | بيبني أي Kaggle notebook (`--stage random_v2 / semgrep_v2 / final_model / tune_v2 / semgrep`) ومعاه `kaggle/seniordev_code.zip`. **أي تعديل في `src/` لازم بعده تبني الـ notebooks تاني.** |
| `build_kaggle_bundle.py` | بيعمل `seniordev_code.zip` والـ hash بتاعه. `make_notebook.py` بيناديه، فمش محتاجة تشغّليه لوحده. |
| `preprocess.py` | بيثبت التنضيف ويبني `final_dataset_v2.jsonl`. شغّليه بس لو هتبني الداتا من الأول. |
| `error_analysis.py` | الـ confusion matrices وأمثلة الـ error analysis (`results/`). بيشتغل على الـ CPU من الـ npz المحفوظة. |
| `eval_owasp.py` | تقييم الموديل على OWASP Benchmark على مستوى الملف (`results/owasp_eval.*`). محتاج فولدر OWASP. |
| `make_notebook_jvb.py` | بيبني `kaggle/seniordev_jvb_graphcodebert.ipynb` (الـ checkpoint بتاع JavaVulBench على الـ val/test بتوعنا). |
| `jvb_overlap.py` | بيحسب التداخل (نفس الكود / نفس المشروع / نفس الـ CVE) بين الـ val/test بتوعنا والـ train بتاع JavaVulBench → `kaggle/jvb_overlap_project.json`. |
| `jvb_eval.py` | دالة المقاييس الـ binary اللي الـ notebook بتاع JavaVulBench بيستخدمها. |
| `build_cwe_info.py` | بيعمل `src/seniordev_sec/cwe_info.json` من الـ train بس. |

## 3) الـ notebooks (`kaggle/`): كلها بتتعمل بـ `make_notebook.py`، ومتتعدّلش بإيدك
| الملف | بيعمل إيه / إمتى تستخدميه |
|---|---|
| `seniordev_code.zip` | الكود اللي بيترفع على Kaggle كـ dataset باسم `seniordev-code`. لو الـ hash بتاعه مختلف، الـ notebook بيطبع WARNING ويكمّل عادي (الـ hash بيتسجل في الـ outputs بس عشان نعرف أي كود اتشغّل). |
| `seniordev_final_model.ipynb` | بيدرّب الموديل النهائي (Semgrep، seed 1) ويحفظه عشان الـ inference → `final_model/`. |
| `seniordev_semgrep_v2.ipynb` | Semgrep على v2 بـ 3 seeds، والـ control هو الـ baseline v2. |
| `seniordev_random_v2.ipynb` | الـ random split على v2، عشان نشوف التقسيم العشوائي بينفخ الأرقام قد إيه. |
| `seniordev_jvb_graphcodebert.ipynb` | الـ checkpoint المنشور بتاع JavaVulBench على الـ val/test بتوعنا، على 3 مستويات تداخل. |
| `jvb_overlap_project.json` | مُدخل الـ notebook اللي فوق (اتعمل بـ `jvb_overlap.py`). |

## 4) الـ docs (`docs/`)
| الملف | فيه إيه / إمتى تقريه |
|---|---|
| `HANDOFF.md` | **ابدئي منه**: كل القرارات والنتايج بالترتيب. |
| `FILES_GUIDE.md` | الصفحة دي. |
| `CODE_GUIDE.md` | شرح الكود ملف ملف: بيعمل إيه وبيتنفذ إزاي. |
| `OUTPUT_SCHEMA.md` | شكل الـ JSON اللي `predict.py` بيطلّعه. ابعتيه للفريق. |
| `PREPROCESSING.md` | إزاي اتعملت v2، وليه (الشكل كان بيفضح المصدر). |
| `DATA_QUALITY.md` | تقرير جودة الداتا (اتعمل على الـ clean data قبل v2). |
| `LABEL_CLEANING_CHECK.md` | الـ commits الكبيرة وأثرها على الـ labels. |
| `TUNING_V2.md` | الضبط على v2 ومنين جه الـ baseline v2. |
| `V2_RANDOM_AND_SEMGREP.md` | أرقام الـ baseline v2، والـ random split، وSemgrep على v2. |
| `FINAL_MODEL.md` | الموديل النهائي: بيتدرب إزاي، وفيه إيه، وبيتقارن بإيه. |

## 5) النتايج (`results/` وغيره)
| الملف | فيه إيه |
|---|---|
| `results/confusion_matrix.csv` | الـ confusion matrix بتاعة الـ baseline v2 (5x5، متوسط 3 seeds، الـ test). |
| `results/confusion_matrix_semgrep_v2_seed1.csv` | نفس الحاجة لـ Semgrep v2، seed 1 بس. |
| `results/error_analysis.md` | المصفوفتين، و3 أمثلة حقيقية من كل نوع: ثغرة اتمسكت، وثغرة فلتت، وإنذار غلط. |
| `results/owasp_eval.md` / `.csv`، و`owasp_files.csv` | نتيجة OWASP لكل CWE، والتوقع لكل ملف. **اقري الـ FPR جنب الـ F1 دايماً.** |
| `results/demo_sqli_before.java` / `demo_sqli_after.java` + `_prediction.json` | الـ demo الأول: SQL injection قبل الإصلاح (الموديل بيقول CWE-89 بـ 0.994، وSemgrep بيمسك سطر 8) وبعده (`PreparedStatement`، والموديل بيقول SECURE بـ 0.935). |
| `results/sample_test_file.java` + `_prediction.json` + `_truth.csv` | مثال جاهز لـ `predict.py`: ملف، والـ output بتاعه، والإجابة الصح. |
| `final_model/` | الموديل النهائي (480 MB): `model/` و`model_card.json` والمقاييس و`semgrep_seed1.npz`. **موجود على الجهاز بس، ومش بيتحط على GitHub.** |
| `stage1_semgrep/` | الـ rules (`rules/seniordev_java_wide.yaml`)، و`results/findings.jsonl` (الكود محتاجه)، و`results/final/` (مرجع stage 1 اللي التستات بتستخدمه). الكود (`code/0-5`) خاص بـ stage 1 على الـ clean data؛ **متعدّليهوش**. |
| `label_review/` | مراجعة الـ labels بتاعة الـ 180 method المصابة في الـ test: الـ scripts، و`claude_review.csv` (الحكم لكل method)، و`REVIEW_RESULTS.md` (النتيجة)، و`metrics_without_unrelated.py` (المقاييس من غير الـ methods اللي اتحكم إنها "unrelated"). الفولدر `cache/` كاش بس. |

## 6) التستات (`tests/`): كلها على الـ CPU
| الملف | بيتأكد من إيه / إمتى تشغّليه |
|---|---|
| `test_pipeline.py` | checks سريعة على داتا متألفة. **بعد أي تعديل في `src/`.** |
| `verify_stage1.py` | إن `src/` بيعمل بالظبط اللي عمله notebook الـ stage 1، على الداتا كلها (حوالي دقيقتين). **بعد أي تعديل في `src/`.** |
| `test_kaggle_notebook.py` | الـ notebook المتولّد بيشتغل من غير تدريب. **بعد أي تعديل في `src/`.** |
| `test_v2_notebooks.py` | الـ notebooks بتاعة random_v2 وsemgrep_v2 وfinal_model، بتدريب مزيّف (حوالي 4 دقايق). |
| `test_tune_notebook.py` | notebook الضبط بـ 4 sessions مزيّفة. |
| `test_inference.py` | `predict.py` والـ `Predictor` بموديل صغير مزيّف وSemgrep الحقيقي (حوالي 3 دقايق). |
| `test_jvb_notebook.py` | notebook الـ JavaVulBench على عينة (بينزّل 0.5 GB أول مرة). |
| `verify_loop.py` | loop التدريب في `src/` بيدّي نفس الأوزان بتاعة الـ stage 1 على موديل صغير. |
| `third_party/semgrep_integration/tests` | تستات الـ Semgrep package بتاعة الفريق: `cd third_party/semgrep_integration && python -m pytest -q`. |

## 7) الباقي
| الملف | بيعمل إيه |
|---|---|
| `third_party/semgrep_integration/` | الـ Semgrep package بتاعة الفريق (runner وnormalizer وrules). الـ inference بيستخدمه. متعدّليهوش. |
| `final_dataset.jsonl` | الداتا الخام (13,448 method). منها اتعملت الـ clean وv2. **متدرّبيش عليها.** |
| `final_dataset_clean.jsonl` | الداتا من غير كود التستات. بتتستخدم بس عشان نعيد الـ stage 1. |
| `final_dataset_v2.jsonl` | **الداتا الوحيدة للتدريب.** |
| `README.md` | للفريق: الموديل بيعمل إيه، وإزاي تشغّلي `predict.py`، والنتايج. |
| `CLAUDE.md` | القواعد بتاعة المشروع (local بس، مش على GitHub). |
| `requirements.txt` | المكتبات. وSemgrep لازم يبقى 1.187.0 بالظبط. |
| `.gitignore` | الحاجات اللي مش بتروح GitHub: الداتا، وأي ملف فيه كود methods من الداتا (الـ batches بتاعة `label_review`، و`for_you_20.md`، و`semgrep_flagged.csv`، والـ `scan_info.json`، و`results/sample_test_file.java`، و`results/error_analysis.md`، و`docs/DATA_QUALITY.md`)، والـ npz، والـ zip، و`final_model/`، و`archive/`، والكاش، و`CLAUDE.md`. الملفات دي موجودة على الجهاز عادي. |

## `archive/`: حاجات قديمة، اتنقلت ومفيش حاجة اتمسحت (نفس ترتيب الفولدرات)
- `archive/notebooks/`: `seniordev_final_dataset.ipynb` (اللي بنى `final_dataset.jsonl`) و`seniordev_stable_training.ipynb` (الـ recipe القديمة).
- `archive/kaggle/`: notebook الـ stage 1 على الـ clean data (`seniordev_semgrep.ipynb`) وnotebook الضبط (`seniordev_tune_v2.ipynb`). الاتنين خلصوا، ولو احتجتيهم ابنيهم تاني بـ `make_notebook.py`. وكمان `seniordev_pretrained_ref.ipynb` (الموديل قبل الـ fine-tuning): الـ mode ده اتشال من الكود ومبقاش ينفع يتبني تاني.
- `archive/docs/PROJECT_MAP.md`: الخريطة القديمة. الصفحة دي بدالها.
- `archive/results/error_analysis_2026-12-14.md`: النسخة الطويلة القديمة من الـ error analysis.
- `archive/README_old.md`: الـ README القديم (كان بيقول إن الـ clean هي الداتا الوحيدة، وده مبقاش صح).
- `archive/scripts/`: فحوص اتعملت مرة واحدة ونتيجتها في `docs/`: `check_data_quality.py` (`docs/DATA_QUALITY.md`)، `check_source_style.py` (`docs/PREPROCESSING.md`)، `sinks.py` و`label_cleaning_check.py` (`docs/LABEL_CLEANING_CHECK.md`).
- `archive/stage1_semgrep/code/`: `4_make_kaggle_notebook.py` (بنى notebook الـ stage 1، والـ notebook نفسه لسه في `stage1_semgrep/kaggle/`) و`5_check_rules.py` (قوة الـ rules، النتيجة في `stage1_semgrep/results/rules_check.csv`).
- `archive/label_review/`: سكريبتات مراجعة labels الـ train/val اللي ماكملتش (`make_batches.py` و`review_progress.py` و`calibration_agreement.py` و`build_exclude.py`). الـ batches نفسها لسه في `label_review/`.
- السكريبتات دي مبتتشغّلش من الأرشيف، لأن المسارات جوّاها بتدوّر جنب الفايل.
- `archive/Test.java` و`archive/result.json`: تجربة سريعة لـ `predict.py`.
- فيه كمان أرشيف أقدم برّه المشروع: `../seniordev-security-archive/`.
