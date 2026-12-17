"""Parse the 4 supported CWEs from MITRE's XML into retrievable chunks."""
import json
import sys
from pathlib import Path
from lxml import etree

SUPPORTED = {"89": "SQL Injection", "79": "XSS", "78": "OS Command Injection", "22": "Path Traversal"}
# Child/variant weaknesses (CWE-80, 23, 564, ...) are deliberately NOT loaded: their text is near-identical to the
# parent's, so they outrank it and the citation names the variant (seen with CWE-80 on XSS and CWE-23 on path traversal).
CHILDREN = {}
PARENT = {c: p for p, cs in CHILDREN.items() for c in cs} | {p: p for p in SUPPORTED}


def text_of(el) -> str:
    if el is None:
        return ""
    return " ".join("".join(el.itertext()).split())


def parse(xml_path: str):
    tree = etree.parse(xml_path)
    ns = {"c": tree.getroot().nsmap[None]}
    chunks = []
    for w in tree.iterfind(".//c:Weakness", ns):
        cwe = w.get("ID")
        if cwe not in PARENT:
            continue
        name = w.get("Name")
        base = {"cwe_id": f"CWE-{PARENT[cwe]}", "title": name}

        def add(section, text):
            if text:
                chunks.append({**base, "kind": "cwe", "section": section,
                               "source_ref": f"CWE-{cwe}#{section}", "text": text})

        add("description", text_of(w.find("c:Description", ns)))
        add("extended_description", text_of(w.find("c:Extended_Description", ns)))
        add("background", text_of(w.find("c:Background_Details", ns)))
        add("consequences", " ".join(f"{text_of(c.find('c:Scope', ns))}: {text_of(c.find('c:Note', ns))}"
                                     for c in w.iterfind(".//c:Common_Consequences/c:Consequence", ns)
                                     if c.find("c:Note", ns) is not None))
        for i, d in enumerate(w.iterfind(".//c:Detection_Methods/c:Detection_Method", ns)):
            add(f"detection_{i}", text_of(d.find("c:Description", ns)))
        for i, m in enumerate(w.iterfind(".//c:Potential_Mitigations/c:Mitigation", ns)):
            add(f"mitigation_{i}", text_of(m.find("c:Description", ns)))
        for i, ex in enumerate(w.iterfind(".//c:Demonstrative_Examples/c:Demonstrative_Example", ns)):
            code = [text_of(c) for c in ex.iterfind("c:Example_Code", ns)
                    if c.get("Language") in (None, "Java")]
            if code:
                add(f"example_{i}", text_of(ex.find("c:Intro_Text", ns)) + " " + " ".join(code))
    return chunks


if __name__ == "__main__":
    out = parse(sys.argv[1])
    Path("data/cwe_chunks.jsonl").write_text("\n".join(json.dumps(c) for c in out))
    print(len(out), "chunks")
    for cwe in SUPPORTED:
        n = sum(1 for c in out if c["cwe_id"] == f"CWE-{cwe}")
        print(f"CWE-{cwe}: {n} chunks")
