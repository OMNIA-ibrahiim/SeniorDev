# المرحلة 1: ‏Semgrep

كل شغل Semgrep في الفولدر ده. امشي بالترتيب:

| الخطوة | الكود | بيعمل إيه | النتيجة | الحالة |
|---|---|---|---|---|
| 0 | `code/0_remove_test_code.py` | يشيل كود الاختبار من الداتا | `final_dataset_clean.jsonl` (في فولدر المشروع) | خلصت |
| 1 | `code/1_run_semgrep.py` | يشغّل Semgrep (بالـ rules الأوسع) على كل الـ methods | `results/findings.jsonl` | خلصت |
| 2 | `code/2_semgrep_numbers.py` | يحسب أرقام Semgrep لوحده | `results/RESULTS.md` (الجداول) | خلصت |
| 3 | `code/3_add_semgrep_column.py` | يضيف column برأي Semgrep للداتا | `results/final_dataset_semgrep.jsonl` و `results/semgrep_flagged.csv` | خلصت |
| 4 | `../archive/stage1_semgrep/code/4_make_kaggle_notebook.py` (في الأرشيف) | يعمل notebook التدريب (baseline + Semgrep) | `kaggle/seniordev_stage1_semgrep.ipynb` | خلصت، والنتايج في `results/final/` |
| فحص | `../archive/stage1_semgrep/code/5_check_rules.py` (في الأرشيف) | هل الـ rules هي سبب الرقم القليل؟ | جدول 5 في `RESULTS.md` | خلصت |

## تفتحي إيه؟
- **عايزة الأرقام:** `results/RESULTS.md`
- **عايزة تشوفي Semgrep قال إيه:** `results/semgrep_flagged.csv` (بيفتح في Excel)
- **عايزة تدرّبي:** ارفعي `final_dataset_clean.jsonl` كـ dataset على Kaggle (مرة واحدة)، وبعدين ارفعي `kaggle/seniordev_stage1_semgrep.ipynb` وضيفي الـ dataset ده فيه

## الـ rules
بنستخدم `rules/seniordev_java_wide.yaml`: نسخة من rules التيم، الفرق الوحيد إنها بتشك في **أي parameter في أي method**، مش بس `String` في method نوعها `public`.

## أرقام قديمة للمقارنة
- `results/team_rules`: ‏rules التيم الأصلية، بعد تنضيف الداتا.
- قبل ما نشيل كود الاختبار: اتنقلت بره المشروع في `seniordev-security-archive/old_results/stage1_before_cleaning`.
