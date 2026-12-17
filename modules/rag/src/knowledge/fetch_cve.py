"""Fetch Java-related CVEs for the 4 supported CWEs from NVD -> data/cve_chunks.jsonl
Retries with backoff and resumes: a CWE already saved in data/cve_cache/ is skipped."""
import json
import os
import time
from pathlib import Path
import requests

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CWES = ["CWE-89", "CWE-79", "CWE-78", "CWE-22"]   # delete data/cve_cache/ to refetch after changing PER_CWE
PER_CWE = 300        # CVEs kept per CWE (NVD pages of PAGE)
PAGE = 100
CACHE = Path("data/cve_cache")


def fetch(cwe, tries=5):
    out = []
    for start in range(0, PER_CWE, PAGE):
        page, total = fetch_page(cwe, start, tries)
        if page is None:
            return None if not out else out
        out += page
        if start + PAGE >= total:
            break
        time.sleep(7 if not os.getenv("NVD_API_KEY") else 1)
    return out


def fetch_page(cwe, start, tries):
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.getenv("NVD_API_KEY") else {}
    for attempt in range(1, tries + 1):
        try:
            r = requests.get(URL, params={"cweId": cwe, "keywordSearch": "java",
                                          "resultsPerPage": PAGE, "startIndex": start},
                             headers=headers, timeout=(10, 120))
            r.raise_for_status()
            break
        except requests.RequestException as e:
            wait = 15 * attempt
            print(f"  {cwe} attempt {attempt}/{tries} failed ({type(e).__name__}); retry in {wait}s")
            time.sleep(wait)
    else:
        return None, 0
    out = []
    for v in r.json().get("vulnerabilities", []):
        cve = v["cve"]
        desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        if desc:
            out.append({"kind": "cve", "cwe_id": cwe, "title": cve["id"], "source_ref": cve["id"],
                        "text": desc, "section": "nvd", "published": cve.get("published", "")[:10]})
    return out, r.json().get("totalResults", 0)


if __name__ == "__main__":
    CACHE.mkdir(parents=True, exist_ok=True)
    rows = []
    for cwe in CWES:
        f = CACHE / f"{cwe}.json"
        if f.exists():
            got = json.loads(f.read_text())
            print(cwe, len(got), "CVEs (cached)")
        else:
            got = fetch(cwe)
            if got is None:
                print(cwe, "FAILED, rerun the script later to resume")
                continue
            f.write_text(json.dumps(got))
            print(cwe, len(got), "CVEs")
            time.sleep(7 if not os.getenv("NVD_API_KEY") else 1)
        rows += got
    with open("data/cve_chunks.jsonl", "w") as out:
        out.write("\n".join(json.dumps(r) for r in rows))
    print("total", len(rows))
