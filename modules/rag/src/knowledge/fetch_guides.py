"""Fetch OWASP Cheat Sheet Series pages (secure-coding fixes with Java examples) -> data/guide_chunks.jsonl

These add the "how to fix it" text the CWE entries only describe in general terms.
Source: https://github.com/OWASP/CheatSheetSeries (CC BY-SA 3.0); every chunk keeps its url in `url`.
Cached in data/guide_cache/, so a rerun does not hit the network again.

  python modules/rag/src/knowledge/fetch_guides.py
"""
import json
import re
from pathlib import Path

import requests

RAW = "https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/{}.md"
PAGE = "https://cheatsheetseries.owasp.org/cheatsheets/{}.html"
CACHE = Path("data/guide_cache")
MAX_CHARS = 1800      # long sections are split on paragraph borders
MIN_CHARS = 250       # skip headings with almost no text

# page -> (short id used in source_ref, fixed cwe or None = infer per section from keywords, allowed inferred cwes)
ALL = {"CWE-89", "CWE-79", "CWE-78", "CWE-22"}
SHEETS = {
    "SQL_Injection_Prevention_Cheat_Sheet": ("SQLI", "CWE-89", ALL),
    "Query_Parameterization_Cheat_Sheet": ("QPARAM", "CWE-89", ALL),
    "Cross_Site_Scripting_Prevention_Cheat_Sheet": ("XSS", "CWE-79", ALL),
    "DOM_based_XSS_Prevention_Cheat_Sheet": ("DOMXSS", "CWE-79", ALL),
    "OS_Command_Injection_Defense_Cheat_Sheet": ("CMDI", "CWE-78", ALL),
    "Java_Security_Cheat_Sheet": ("JAVA", None, ALL),
    "Injection_Prevention_Cheat_Sheet": ("INJ", None, ALL),
    "Input_Validation_Cheat_Sheet": ("INPUT", None, ALL),
    "File_Upload_Cheat_Sheet": ("UPLOAD", None, {"CWE-22"}),
}
# keyword -> cwe, used when the page covers several weaknesses; first match wins
INFER = [
    (r"path traversal|directory traversal|canonical|\.\./|getCanonicalPath|normalize\(", "CWE-22"),
    (r"sql|jdbc|preparedstatement|parameteri[sz]ed quer", "CWE-89"),
    (r"os command|runtime\.exec|processbuilder|shell", "CWE-78"),
    (r"cross.site|xss|html entity|output encod|owasp java encoder", "CWE-79"),
]


def get(page):
    CACHE.mkdir(parents=True, exist_ok=True)
    f = CACHE / f"{page}.md"
    if not f.exists():
        r = requests.get(RAW.format(page), timeout=(10, 60))
        r.raise_for_status()
        f.write_text(r.text)
    return f.read_text()


def sections(md):
    """(heading path, body) for every ## / ### section."""
    out, path, body = [], [], []

    def flush():
        text = "\n".join(body).strip()
        if text and path:
            out.append((" > ".join(path), text))

    for line in md.splitlines():
        m = re.match(r"^(#{1,3})\s+(.*)", line)
        if m and not line.startswith("#!"):
            flush()
            body = []
            depth = len(m.group(1))
            path = path[:depth - 1] + [m.group(2).strip()]
        else:
            body.append(line)
    flush()
    return out


def split(text):
    """Pack paragraphs into chunks of at most MAX_CHARS; a code fence is never cut in half."""
    paras, cur, in_code = [], [], False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_code = not in_code
        cur.append(line)
        if not in_code and not line.strip():
            paras.append("\n".join(cur).strip())
            cur = []
    if cur:
        paras.append("\n".join(cur).strip())
    chunks, acc = [], ""
    for p in filter(None, paras):
        if acc and len(acc) + len(p) > MAX_CHARS:
            chunks.append(acc)
            acc = ""
        acc = f"{acc}\n\n{p}".strip()
    if acc:
        chunks.append(acc)
    return chunks


def infer_cwe(heading, text):
    low = f"{heading} {text}".lower()
    return next((cwe for pat, cwe in INFER if re.search(pat, low)), None)


def build():
    rows = []
    for page, (short, fixed, allowed) in SHEETS.items():
        md = get(page)
        title = page.replace("_Cheat_Sheet", "").replace("_", " ")
        n = 0
        for heading, body in sections(md):
            for piece in split(body):
                if len(piece) < MIN_CHARS:
                    continue
                cwe = fixed or infer_cwe(heading, piece)
                if cwe not in allowed:
                    continue
                rows.append({"kind": "guide", "cwe_id": cwe, "title": f"OWASP {title}: {heading.split(' > ')[-1]}",
                             "source_ref": f"OWASP-{short}#{n}", "section": "owasp",
                             "url": PAGE.format(page), "text": f"{heading}\n{piece}"})
                n += 1
        print(f"{page}: {n} chunks")
    return rows


if __name__ == "__main__":
    rows = build()
    Path("data/guide_chunks.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    by = {}
    for r in rows:
        by[r["cwe_id"]] = by.get(r["cwe_id"], 0) + 1
    print("total", len(rows), by)
