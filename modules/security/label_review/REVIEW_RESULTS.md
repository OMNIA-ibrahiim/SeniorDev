# Label review of the 180 vulnerable methods in the v2 test split: results

> **AI-only review, not yet checked by a human.** The verdicts come from Claude reading the code, the diff and the NVD
> description, without looking at any model prediction. The user's own blind check of 20 methods is still to come.

- Inputs: `review_input.jsonl` (built by `collect.py`: NVD descriptions 62/62 CVEs, GitHub patches 71/71 commits, 61 pair diffs).
- Per-method verdicts: `claude_review.csv` (do not open before the 20 in `for_you_20.md` are judged).
- The 20 methods of the user's sample are **left out of every table below except the two totals**, so they can still be
  judged blind. The totals over 180 minus the tables over the other 160 give the *sum* over the 20, not any single method.

## 1. Totals (all 180)

| verdict | methods | share |
|---|---:|---:|
| real_fix | 77 | 42.8% |
| real_elsewhere | 32 | 17.8% |
| unrelated | 69 | 38.3% |
| unclear | 2 | 1.1% |

| CWE of the label looks right | methods |
|---|---:|
| yes | 175 |
| no | 4 |
| unclear | 1 |

CWE looks wrong: CVE-2020-26217 (XStream deny list = unsafe deserialization, CWE-502; labelled CWE-78), CVE-2025-62254
(ComboServlet file-count limit = denial of service; labelled CWE-22), and one more CVE with a method in the user's 20 (not named).
Unclear: CVE-2025-43774, which NVD lists as REJECTED.

## 2. Per CVE and per project (the 160 methods outside the user's 20)

One krail-jpa refactoring commit (CVE-2016-15018) holds 35 of the 180 methods, and 27 of its 33 shown methods are unrelated.

| how the 160 are counted | real_fix | real_elsewhere | unrelated | unclear |
|---|---:|---:|---:|---:|
| each method counts once (160) | 41.9% | 18.1% | 38.8% | 1.2% |
| without krail-jpa (127) | 50.4% | 20.5% | 27.6% | 1.6% |
| without krail-jpa, openolat, liferay (43) | 51.2% | 14.0% | 34.9% | 0.0% |
| each CVE counts once (56 CVEs) | 70.6% | 9.4% | 17.9% | 2.1% |

**The 16 krail-jpa methods whose files the fix deleted** (no diff exists; judged from the method code and the commit):
12 unrelated (constructors, setters and delegates of the deleted `_LongInt` classes), 2 real_fix (`find`, `deleteValue`: they
run `createQuery` on JPQL text with key values inlined), 2 real_elsewhere (`selectEntity`, `selectFromKey`: they build that
text). None of the 16 is in the user's 20.

### Per project
| repo | real_fix | real_elsewhere | unrelated | unclear | shown | in your 20 (hidden) | commits |
|---|---:|---:|---:|---:|---:|---:|---:|
| liferay/liferay-portal | 31 | 4 | 8 | 2 | 45 | 5 | 40 |
| openolat/openolat | 11 | 16 | 12 | 0 | 39 | 6 | 4 |
| krailorg/krail-jpa | 3 | 3 | 27 | 0 | 33 | 2 | 1 |
| gocd/gocd | 5 | 5 | 8 | 0 | 18 | 2 | 6 |
| retra/retra-system | 4 | 0 | 2 | 0 | 6 | 2 | 1 |
| conductor-oss/conductor | 2 | 0 | 0 | 0 | 2 | 0 | 1 |
| jenkinsci/stapler | 2 | 0 | 0 | 0 | 2 | 0 | 2 |
| jenkinsci/workflow-cps-plugin | 1 | 0 | 1 | 0 | 2 | 0 | 1 |
| ballcat-projects/ballcat-codegen | 0 | 0 | 1 | 0 | 1 | 1 | 1 |
| esapi/esapi-java-legacy | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| jenkinsci/codedx-plugin | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| jenkinsci/custom-checkbox-parameter-plugin | 0 | 0 | 1 | 0 | 1 | 0 | 1 |
| jenkinsci/hpe-application-automation-tools-plugin | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| jenkinsci/monitoring-plugin | 0 | 1 | 0 | 0 | 1 | 0 | 1 |
| netflix/genie | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| x-stream/xstream | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| anantlabs/google-enterprise-connector-dctm | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| winterchens/my-site | 0 | 0 | 1 | 0 | 1 | 0 | 1 |
| webankpartners/wecube-platform | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| wso2/carbon-apimgt | 0 | 0 | 1 | 0 | 1 | 0 | 1 |
| alfresco/alfresco-android-app | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| jenkinsci/global-build-stats-plugin | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| fabric8io/kubernetes-client | 0 | 0 | 0 | 0 | 0 | 1 | 1 |

### Per CVE
| cve_id | project | real_fix | real_elsewhere | unrelated | unclear | shown | in your 20 (hidden) | commits |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| CVE-2016-15018 | krailorg/krail-jpa | 3 | 3 | 27 | 0 | 33 | 2 | 1 |
| CVE-2021-39180 | openolat/openolat | 8 | 0 | 10 | 0 | 18 | 2 | 2 |
| CVE-2021-41242 | openolat/openolat | 3 | 6 | 2 | 0 | 11 | 2 | 1 |
| CVE-2021-41152 | openolat/openolat | 0 | 10 | 0 | 0 | 10 | 2 | 1 |
| CVE-2021-43288 | gocd/gocd | 4 | 1 | 3 | 0 | 8 | 1 | 1 |
| CVE-2022-4593 | retra/retra-system | 4 | 0 | 2 | 0 | 6 | 2 | 1 |
| CVE-2017-12645 | liferay/liferay-portal | 0 | 3 | 2 | 1 | 6 | 0 | 2 |
| CVE-2023-28629 | gocd/gocd | 0 | 0 | 5 | 0 | 5 | 0 | 1 |
| CVE-2022-42121 | liferay/liferay-portal | 1 | 0 | 3 | 0 | 4 | 1 | 3 |
| CVE-2021-43289 | gocd/gocd | 0 | 4 | 0 | 0 | 4 | 0 | 2 |
| CVE-2025-43771 | liferay/liferay-portal | 1 | 0 | 2 | 0 | 3 | 0 | 2 |
| CVE-2025-26074 | conductor-oss/conductor | 2 | 0 | 0 | 0 | 2 | 0 | 1 |
| CVE-2022-25173 | jenkinsci/workflow-cps-plugin | 1 | 0 | 1 | 0 | 2 | 0 | 1 |
| CVE-2022-42111 | liferay/liferay-portal | 2 | 0 | 0 | 0 | 2 | 0 | 2 |
| CVE-2022-42113 | liferay/liferay-portal | 2 | 0 | 0 | 0 | 2 | 0 | 1 |
| CVE-2025-43746 | liferay/liferay-portal | 1 | 0 | 1 | 0 | 2 | 0 | 2 |
| CVE-2025-43770 | liferay/liferay-portal | 2 | 0 | 0 | 0 | 2 | 0 | 2 |
| CVE-2025-43744 | liferay/liferay-portal | 2 | 0 | 0 | 0 | 2 | 0 | 1 |
| CVE-2022-24881 | ballcat-projects/ballcat-codegen | 0 | 0 | 1 | 0 | 1 | 1 | 1 |
| CVE-2025-43807 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 1 | 1 |
| CVE-2022-23457 | esapi/esapi-java-legacy | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2023-2196 | jenkinsci/codedx-plugin | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2022-25189 | jenkinsci/custom-checkbox-parameter-plugin | 0 | 0 | 1 | 0 | 1 | 0 | 1 |
| CVE-2021-22510 | jenkinsci/hpe-application-automation-tools-plugin | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2014-3678 | jenkinsci/monitoring-plugin | 0 | 1 | 0 | 0 | 1 | 0 | 1 |
| CVE-2018-1999007 | jenkinsci/stapler | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2018-1000997 | jenkinsci/stapler | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43815 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43740 | liferay/liferay-portal | 0 | 1 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-62246 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2021-33337 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2023-44310 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-62254 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43735 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43753 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2022-42120 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43813 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-62240 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43757 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2022-42117 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2021-38265 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43734 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2023-44311 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43731 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43774 | liferay/liferay-portal | 0 | 0 | 0 | 1 | 1 | 0 | 1 |
| CVE-2023-44309 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43742 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2025-43811 | liferay/liferay-portal | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2024-4701 | netflix/genie | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2020-26217 | x-stream/xstream | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2014-125083 | anantlabs/google-enterprise-connector-dctm | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2023-29638 | winterchens/my-site | 0 | 0 | 1 | 0 | 1 | 0 | 1 |
| CVE-2021-45746 | webankpartners/wecube-platform | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2022-29183 | gocd/gocd | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2018-20736 | wso2/carbon-apimgt | 0 | 0 | 1 | 0 | 1 | 0 | 1 |
| CVE-2019-15566 | alfresco/alfresco-android-app | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| CVE-2024-28866 | gocd/gocd | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| CVE-2022-27207 | jenkinsci/global-build-stats-plugin | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| CVE-2021-35463 | liferay/liferay-portal | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| CVE-2025-43818 | liferay/liferay-portal | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| CVE-2022-26597 | liferay/liferay-portal | 0 | 0 | 0 | 0 | 0 | 1 | 1 |
| CVE-2021-20218 | fabric8io/kubernetes-client | 0 | 0 | 0 | 0 | 0 | 1 | 1 |

## 3. Model metrics: (a) full test vs (b) test without the 69 "unrelated" vulnerable methods

Computed by `metrics_without_unrelated.py` from the saved npz (3 seeds, argmax, `seniordev_sec.eval.metrics.evaluate`).
(b) keeps every other method: 1,213 methods, 111 vulnerable. Row (a) equals the saved baseline v2 numbers (PR-AUC 0.267, F1 0.301).

**semgrep v2: not computed.** Its notebook has not been run yet, and no semgrep_v2 npz exists on this machine (the
`semgrep_seed1.npz` in Documents is a stage-1 copy, same sha256 as `stage1_semgrep/results/final/`). When it exists:
`python label_review/metrics_without_unrelated.py --baseline <phase D output> --semgrep <semgrep_v2 output>`.

| metric | baseline v2 (a) full test | baseline v2 (b) without unrelated |
|---|---|---|
| pr_auc | 0.267 ± 0.004 | 0.234 ± 0.008 |
| roc_auc | 0.638 ± 0.016 | 0.719 ± 0.018 |
| strat_auc | 0.581 ± 0.019 | 0.646 ± 0.019 |
| binary_f1 | 0.301 ± 0.029 | 0.27 ± 0.036 |
| binary_precision | 0.216 ± 0.032 | 0.173 ± 0.03 |
| binary_recall | 0.5 ± 0.006 | 0.616 ± 0.01 |
| fpr_secure | 0.302 ± 0.055 | 0.302 ± 0.055 |
| macro_f1 | 0.368 ± 0.023 | 0.345 ± 0.042 |
| cwe_acc_on_detected | 0.967 ± 0.011 | 0.961 ± 0.009 |
| pair_acc | 0.481 ± 0.038 | 0.489 ± 0.051 |
| f1_at_val_thr | 0.27 ± 0.009 | 0.212 ± 0.015 |

PR-AUC depends on the share of vulnerable methods, which falls from 14.0% to 9.2% in (b), so it falls even when the ranking
improves; ROC-AUC does not depend on that share.

Baseline v2, share of each group flagged vulnerable (argmax, mean of 3 seeds, all 180):

| group | methods | flagged | median 1 - P(SECURE) |
|---|---:|---:|---:|
| real_fix | 77 | 58.0% | 0.654 |
| real_elsewhere | 32 | 70.8% | 0.793 |
| unrelated | 69 | 31.4% | 0.113 |
| unclear | 2 | 50.0% | 0.363 |
| secure methods | 1,102 | 30.2% | 0.160 |
