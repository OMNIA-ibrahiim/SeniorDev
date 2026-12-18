# data/

Datasets (ReposVul, CodeComplex, BigO(Bench), CWE/CVE dumps) and model weights go here on your own machine.
They are git-ignored on purpose: GitHub rejects files over 100 MB and datasets do not belong in git history.

Put download instructions and checksums for each dataset in this file instead.

## Security module

The security code reads these from `modules/security/`, not from this folder (its paths are fixed there).
Both are git-ignored by `modules/security/.gitignore`. The model: download link below. The dataset: ask the security pair.

| File | Put it at | Size | sha256 |
|---|---|---:|---|
| `final_dataset_v2.jsonl` (training data, built by `modules/security/scripts/preprocess.py`) | `modules/security/final_dataset_v2.jsonl` | 24 MB | `f36ae5a5ac75dac53cb2f39f19fc31df4681f88d23ddf92637cfdd868efb5405` |
| `final_model/` (model weights + `model_card.json`) | `modules/security/final_model/` (or any folder, passed with `--model`) | ~480 MB | `model/model.safetensors`: `13aceccde197f034a50d0672bbf07bfdc188cfb702fb844eaba345b7d6fad215` |

### Get the trained model

1. Download [seniordev_final_model.zip](https://drive.google.com/file/d/1AMnwI2fRGVxmDr_wdgYPixStJ8a49Noc/view?usp=sharing) (462 MB).
2. Check it (PowerShell): `Get-FileHash seniordev_final_model.zip` must print
   `DD58D98F08B3710CF1C582619AF13228B85C84BC418C7FAE2F298E1FFDF17E8E`.
3. Unzip it inside `modules/security/`, so you get `modules/security/final_model/model/` and `modules/security/final_model/model_card.json`.
4. Install and run, from `modules/security/`:
   ```
   python -m pip install -r requirements.txt
   python scripts/predict.py results/demo_sqli_before.java --model final_model --out result.json
   ```
   Expected: `getUser` -> **CWE-89** (score 0.994), `add` -> SECURE.
