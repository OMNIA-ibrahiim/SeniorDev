# ضبط الإعدادات على v2، وbaseline v2

**الهدف:** نشوف إعداد تاني أحسن من الحالي على `final_dataset_v2.jsonl` ولا لأ، وبعدها نثبّت baseline v2.
**القاعدة الأساسية:** كل اختيار بيتعمل على **val بس** بالـ PR-AUC. توقعات الـ test بتتحفظ **مقفولة** (sealed) من غير مقاييس ولا طباعة، ومحدش بيفتحها لحد ما القرار يتحفظ (قاعدة 1).

| فين | إيه |
|---|---|
| الكود | `src/seniordev_sec/model/tune.py` |
| الـ notebook | `archive/kaggle/seniordev_tune_v2.ipynb` (archived: the tuning is done; rebuild with `make_notebook.py --stage tune_v2`) (بيتعمل بـ `python scripts/make_notebook.py --stage tune_v2`) |
| الكود على Kaggle | `kaggle/seniordev_code.zip` (dataset اسمها `seniordev-code`) |
| التست على الجهاز | `python tests/test_tune_notebook.py` |

**الحالة: لسه ما اتشغّلش على Kaggle، ومفيش ولا run اتدرّب.**

## الإعداد الحالي (اللي بنقارن بيه)
‏`lr1e-05_ep6`: يعني lr 1e-5، و6 epochs، ومتوسط آخر 3 epochs، و`balance='weights'`، و`source_balance=False`. وباقي الـ recipe زي `config.Recipe` بالظبط.

## المراحل
كل run اسمه `<config>_s<seed>`، زي `lr2e-05_ep4_s1`. ‏ومرحلة د اسمها `test_<config>_s<seed>`.

| المرحلة | الـ runs | عددها | بتستنى إيه |
|---|---|---:|---|
| أ (A) | ‏lr ∈ {1e-5, 2e-5, 3e-5} × epochs ∈ {4, 6}، ‏seed 1 | 6 | — |
| ب (B) | أحسن واحد في أ + `oversample` (cap 4)، وأحسن واحد في أ + `source_balance`، ‏seed 1 | 2 | كل أ |
| ج (C) | أحسن **2** في أ وب (val PR-AUC بتاع seed 1) × seeds 2 و3. ولو الحالي مش منهم، يتضاف هو كمان | 4 أو 6 | كل ب |
| القرار | من val بس، ويتحفظ في `decision.json` | — | كل ج |
| د (D) | الفايز × seeds 1 و2 و3: **بيفتح الـ sealed بتاعه** ويحسب الـ test = baseline v2. ‏seed الـ sealed بتاعه مش موجود بس هو اللي بيتدرّب | 0 (لو كل الـ sealed موجود) | القرار |

**القرار:** من الإعدادين، ناخد صاحب أعلى متوسط val PR-AUC على الـ 3 seeds. ياخد مكان الحالي **بس لو**:

`متوسطه > متوسط الحالي + 2 × std الحالي`  (الـ std على الـ 3 seeds، ‏ddof=1، زي `report.compare`)

غير كده الحالي يفضل. ولو حصل تعادل في الترتيب، الحالي يكسب.

## الـ test المقفول (sealed)
- كل run في أ وب وج بيتوقع على الـ test **بعد التدريب**، ويحفظ الاحتمالات بس في `sealed/<run_id>_test.npz` (‏`P_test` و`sid_test`). مفيش مقاييس، ولا طباعة، ولا سطر في `tune_runs.csv` (‏`run_one(..., with_test=False, seal_test=...)`).
- **الـ function الوحيدة اللي بتفتح ملف sealed هي `read_sealed`**، وفيها `assert` إن `decision.json` موجود. باقي الكود بيدوّر على **اسم** الملف بس (عشان يقول موجود ولا لأ)، ومابيفتحوش.
- ملفات الـ sealed **مابتتنسخش** من session لـ session (عشان مفيش حاجة تقراها قبل القرار). فكل session بيبقى فيها الـ sealed بتاع الـ runs اللي اتعملت فيها بس، و**الـ session اللي فيها د لازم يبقى معاها output كل الـ sessions اللي فاتت كـ Input**.
- مرحلة د: لكل seed من الـ 3، لو لقت الـ sealed بتاعه وملف val بتاعه، بتحسب الـ test منهم (من غير تدريب). لو حاجة منهم ناقصة، بتدرّب الـ seed ده بس، وبتطبع إنه اتدرّب ليه. وفي `tune_runs.csv` العمود `from_sealed` بيقول كل seed جه منين.
- ‏`verify_loop.py` بيثبت إن الـ sealed هو هو توقعات الـ test اللي كانت هتطلع من run عادي (على model صغير عشوائي).

## موازنة المصادر (`source_balance`، اختيار جديد، مقفول default)
**المشكلة:** نسبة المصاب مختلفة جدًا من مصدر للتاني، فالـ model ممكن يتعلم "المصدر" بدل الثغرة.
**الحل:** في train بس، أوزان السليم في كل مصدر بتتضرب في رقم واحد، بحيث نسبة المصاب (بالأوزان) تبقى زي بعض في كل المصادر. ‏المصاب وزنه 1 زي ما هو، زي وزن الطول بالظبط. ‏val وtest مابيدخلوش.

| المصدر | نسبة المصاب بالأوزان قبل | بعد | أوزان السليم اتضربت في |
|---|---:|---:|---:|
| CVEfixes | 0.237 | 0.121 | ×2.25 |
| JavaVulBench | 0.174 | 0.121 | ×1.53 |
| MegaVul | 0.053 | 0.121 | ×0.41 |

(بعد خطوة 4 ووزن الطول. وبعدها متوسط وزن السليم بيرجع 1، وأكبر وزن بيبقى 9.16 بدل 4.07.)
الكود: `source_balance_weights` في `preprocessing.py` (خطوة 5ب)، و`prepare.make_splits` بينادي عليها بس لو `Recipe.source_balance=True`.

## إزاي تشغّليه على Kaggle
1. ارفعي `kaggle/seniordev_code.zip` كـ **version جديدة** للـ dataset `seniordev-code` (البصمة الحالية مكتوبة في الـ notebook، ولو مختلفة الـ notebook هيقف).
2. افتحي `archive/kaggle/seniordev_tune_v2.ipynb` (archived: the tuning is done; rebuild with `make_notebook.py --stage tune_v2`)، وضيفي Input: ‏`final_dataset_v2.jsonl` و`seniordev-code`.
3. في cell ‏4 غيّري `RUNS`، وبعدين **Save Version → Save & Run All (Commit)**.
4. للـ session اللي بعدها، ضيفي **output الـ sessions اللي فاتت** كـ Input. الـ notebook بيقرا `tune_runs.csv` منها، ويتخطّى اللي اتعمل، ويكمّل.

**`RUNS` بياخد** مراحل (`'A'`، `'B'`، `'C'`، `'D'`) أو أسماء runs. أمثلة لتقسيم على sessions أو حسابات (‏T4 فيها حوالي 12 ساعة للـ session):

| session | `RUNS` | الوقت التقريبي |
|---|---|---:|
| 1 | `['lr1e-05_ep4_s1', 'lr1e-05_ep6_s1', 'lr2e-05_ep4_s1']` | ~2 ساعة |
| 2 (حساب تاني، بالتوازي) | `['lr2e-05_ep6_s1', 'lr3e-05_ep4_s1', 'lr3e-05_ep6_s1']` | ~2 ساعة |
| 3 (output 1 و2 كـ Input) | `['B', 'C']` | ~5 لـ 6 ساعات |
| 4 (output **1 و2 و3** كـ Input) | `['C', 'D']` | ~0 لـ 2 ساعة (د نفسها دقايق لو كل الـ sealed موجود) |

- لو مرحلة لسه مستنية اللي قبلها، الـ notebook **بيتخطاها** وبيطبع هي مستنية إيه.
- كل run بيتحفظ أول ما يخلص: ‏`npz` (فيه `P_val` بس)، وسطر في `tune_runs.csv`، والـ epochs في `tune_epochs.csv`. ‏فلو الـ session وقفت في النص، مش بنخسر غير الـ run اللي كان شغال.
- الـ output بتاع كل session فيه كل اللي اتعمل لحد دلوقتي (مش بس اللي اتعمل فيها).

**الوقت الكلي:** 12 لـ 14 run تدريب، حوالي **8 لـ 10 ساعات GPU**. ‏(stage 1 كان حوالي 45 دقيقة للـ run. ‏4 epochs أقل، و`oversample` حوالي ×1.4. وتوقع الـ test المقفول بيزوّد دقيقة أو اتنين لكل run.)

## الملفات اللي بتطلع
| الملف | فيه إيه |
|---|---|
| `tune_runs.csv` | سطر لكل run: الإعداد، والـ seed، والوقت، ومقاييس val (‏`val_pr_auc`، ‏`val_binary_f1`، ‏`val_pair_acc`...). ‏runs مرحلة د فيها كمان `test_*` |
| `tune_epochs.csv` | loss وval PR-AUC لكل epoch |
| `<config>_seed<k>.npz` | احتمالات val (أ وب وج) |
| `sealed/<run_id>_test.npz` | احتمالات الـ test المقفولة، للـ runs اللي اتعملت في الـ session دي بس. ماتفتحيهاش |
| `decision.json` | القرار: الإعدادين، ومتوسط وstd كل واحد، والحد، والفايز |
| `baseline_v2/` | بعد د: ‏`control_seed{1,2,3}.npz` (val وtest)، و`runs.csv`، و`epochs.csv`، و`headline.csv`، و`recipe.json`. ‏نفس شكل `stage1_semgrep/results/final/` |

## التأكد على الجهاز (من غير GPU ولا تدريب حقيقي)
| الفحص | النتيجة |
|---|---|
| `tests/test_tune_notebook.py`: الـ notebook من الـ zip في 4 sessions وهمية، و`run_one` متبدّل بحاجة بتطلّع احتمالات وهمية. **وكل فتح لملف في `sealed/` بيتسجّل** وهي شغالة | ‏sessions 1–3 كتبوا 11 ملف sealed و**ماقروش ولا واحد**. ‏`read_sealed` قبل القرار اترفض. في session 4: اتقرا الـ sealed بتاع الفايز بس (seeds 1 و3) بعد `decision.json`، وseed 2 (اتمسح عمدًا) هو بس اللي اتدرّب. كل run اتحفظ أول ما خلص، ومفيش run اتعاد، والداتا الغلط اترفضت |
| `tests/test_pipeline.py`: ترتيب المراحل، وضم الحالي في ج، وقاعدة 2×std، والتعادل، و`source_balance` | ‏11 من 11 |
| `tests/verify_loop.py`: ‏`with_test=False` | نفس الـ model ونفس `P_val`، ومفيش test في الـ npz ولا في المقاييس. ملف الـ sealed = توقعات الـ test بتاعة الـ run العادي بالظبط. ولو اتبعت test من غير `seal_test` (أو العكس) بيرفض |
| الـ default ماتغيرش | ‏`verify_loop`: أكبر فرق في الأوزان 0.0. ‏`verify_stage1`: ‏15 من 15. وبصمة v2 = `config` |
