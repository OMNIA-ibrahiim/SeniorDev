# الموديل النهائي (`final_model`): موديل واحد محفوظ عشان الـ inference
اتبنى يوم 2026-12-14، **ولسه ما اتشغّلش على Kaggle**.

- **الـ notebook:** `kaggle/seniordev_final_model.ipynb`. بيتبني بـ `python scripts/make_notebook.py --stage final_model`.
- **التست:** `python tests/test_v2_notebooks.py`، وده بيشغّل الـ notebook بتدريب وهمي.

## بيدرّب إيه
- **نفس الـ `semgrep` arm بتاع `semgrep_v2` بالظبط:**
  - v2، والـ project split، ونفس الـ chunks.
  - الـ findings منقولة بـ `orig_lines` (‏1029 / 0 / 1).
  - lr 1e-5، و6 epochs، ومتوسط آخر 3 epochs، وclass weights، وargmax.
- **seed واحد بس**، وهو أول seed في `config.Recipe.seeds` (يعني 1). اتحدد قبل التدريب، ومش متختار من أي نتيجة.
- **val بيتعرض بس**، ومفيش أي حاجة بتتختار عليه ولا على الـ test.
- **قبل التدريب الـ notebook بيقف لو:**
  - الإصدارات مش هي (torch 2.11.0+cu130، وtransformers 5.20.2).
  - الـ GPU مش **T4 x2** (‏`device_count() == 2`)، زي semgrep_v2 وbaseline v2. ده الاختيار الوحيد لـ T4 على Kaggle.
  - الـ sha256 بتاع `final_dataset_v2.jsonl` مختلف عن `config.DATASETS['v2']['sha256']`.
- **الكود مابيستخدمش DataParallel:** الموديل على `cuda`، يعني `cuda:0` بس، والـ GPU التاني مابيشتغلش.

## الـ output: `/kaggle/working/final_model/`
| الملف | فيه إيه |
|---|---|
| `model/` | ‏`config.json` (فيه `id2label`)، و`model.safetensors`، وملفات الـ tokenizer. بيتحمّل بـ `from_pretrained` |
| `model_card.json` | كل اللي الـ inference محتاجه عشان يبني الـ input بالظبط (تحت) |
| `metrics.csv` | مقاييس الـ test، وكمان مقاييس val (‏`val_*`) |
| `epochs.csv` | الـ loss وval PR-AUC لكل epoch |
| `semgrep_seed1.npz` | ‏`P_val`، و`sid_val`، و`P_test`، و`sid_test` |
| `compare_semgrep_v2.csv` | لو output الـ semgrep_v2 مرفوع بس |

**`model_card.json` فيه:**
- **الإعداد:** الـ recipe، والـ seed، والـ code hash، وملف الداتا والـ sha256 بتاعه، والأعداد، وبصمة الـ chunks.
- **الـ labels:** ‏`0 SECURE، 1 CWE-89، 2 CWE-79، 3 CWE-78، 4 CWE-22`.
- **القرار:** ‏argmax. والـ method بتاخد الـ chunk اللي فيه أقل P(SECURE).
- **الـ input:** ‏`<s> context </s></s> code chunk </s>`.
  - max_len 512، وcontext 64، وwindow 444، وoverlap 126، وstride 318.
  - كل الـ chunks بتتحسب في التوقع.
- **شكل الـ context بالظبط** (من `context.context_format`):
  - مفيش finding: `semgrep: no finding`
  - فيه finding: `semgrep: <CWE> <name> at: <السطر>`، والـ findings مفصولة بـ ` ; `، وأقصى عدد 2.
- **الكود قبل الموديل:**
  - الكود بيتعمله `preprocessing.normalise_code`.
  - Semgrep بيشتغل على الكود قبل التنضيف، وسطوره بتتنقل بـ `orig_lines`.
- **Semgrep (‏`config.SEMGREP`):**
  - الإصدار 1.187.0.
  - الـ rules نسخ محلية متجمدة، مش من الـ registry:
    - `stage1_semgrep/rules/seniordev_java_wide.yaml` (sha256 `ba8478d1…`)
    - `third_party/semgrep_integration/semgrep-community-rules/java` (‏253 ملف، والـ sha256 بتاع الفولدر `71b4a6b2…`، محسوب بـ `context.rules_sha256`)
  - كل method بتتحط لوحدها في `class SeniorDevWrapper { … }` من غير imports.
- **البيئة والنتايج:** الإصدارات، والـ GPU، والتاريخ، والوقت، وأرقام test وval، والمقارنة.

**الـ rules دي هي نفسها اللي عملت الـ scan:**
- الـ 11 rule اللي ظهرت في `findings.jsonl` كلها موجودة في النسختين.
- ملفات الـ community أقدم من الـ scan.
- التست بيعيد حساب الـ sha256 ويقارنه بـ `config`. لو حد غيّر rule، التست بيقع.

## المقارنة مع `semgrep_v2` seed 1
لو output الـ semgrep_v2 مرفوع، الـ notebook بيطبع المقاييس جنب بعض، وبيطبع:
- كام method الـ argmax بتاعها اتغير.
- أكبر فرق في الاحتمالات.
- هل الإعداد والـ findings والإصدارات والـ GPU متطابقين.

ولو الـ F1 اختلف أكتر من 0.01، بيقول كده صريح، ومعاه السبب:
- **لو كل حاجة متطابقة:** السبب الأقرب إن الـ GPU مش deterministic (‏cuBLAS، والجمع الـ atomic، والـ fp16). الفرق ده بيكبر على 6 epochs.
  - كل method مصابة بتتقلب بتحرّك الـ F1 حوالي 0.003.
  - الـ noise floor بتاع الـ F1 هو 0.040.
- **غير كده:** بيقول أنهي حاجة مختلفة.

الـ code hash هيختلف (‏`f2988d74…` قصاد `be11cf3e…`)، لأن الكود الجديد زوّد `save_model` وhelpers بس، وده مابيغيّرش التدريب. `verify_loop` بيثبت إن الموديل بنفس الـ weights بالظبط، سواء فيه `save_model` ولا لأ.

## خطوات Kaggle
1. ارفعي `kaggle/seniordev_code.zip` **كـ new version** من dataset الـ `seniordev-code`. الـ hash الجديد `f2988d74531c393d`.
2. اعملي notebook جديد من `kaggle/seniordev_final_model.ipynb`.
3. *Add Input*:
   - dataset الـ v2 (`final_dataset_v2.jsonl`)
   - `seniordev-code`
   - (اختياري) output الـ semgrep_v2
4. الإعدادات: Accelerator **GPU T4 x2**، وInternet **On**.
5. **Save Version → Save & Run All (Commit)**. الوقت حوالي ساعة (run واحد بحوالي 45 لـ 50 دقيقة).
6. من Output نزّلي فولدر `final_model/` كله (حوالي 500 MB).

## الـ inference (لسه ماتكتبش)
- **`src/seniordev_sec/inference.py`:**
  1. يقرا `final_model/model` و`model_card.json`.
  2. يشغّل Semgrep بالـ rules المتجمدة (بعد ما يتأكد من الـ sha256) على الـ method الأصلية، بنفس الـ wrapper.
  3. يعمل `normalise_code` وينقل السطور بـ `orig_lines`.
  4. يبني الـ context بـ `context.semgrep_ids`.
  5. يقسم الكود بـ `chunking.chunk_method`.
  6. يحسب كل chunk، وياخد أقل P(SECURE)، وبعدين argmax.
- **`scripts/predict.py`:** CLI.
- كل الأرقام بتتقري من `model_card.json`.
