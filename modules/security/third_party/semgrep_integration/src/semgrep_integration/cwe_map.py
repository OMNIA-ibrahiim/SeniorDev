"""CWE extraction and mapping to the 4 vulnerability types SeniorDev supports.

Semgrep rules write the CWE in different shapes:
    cwe: CWE-89                                   (plain string, our old custom rules)
    cwe: ["CWE-89: Improper Neutralization ..."]  (list of strings, registry rules)
This module turns all of them into one thing: an integer id + a vulnerability_type.
"""
import re

# The 4 supported types -> their main CWE (this is the project scope).
TYPE_TO_CWE = {
    "sql_injection": 89,
    "path_traversal": 22,
    "xss": 79,
    "os_command_injection": 78,
}

CWE_NAMES = {
    89: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    22: "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    79: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    78: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
}

# CWE id -> type. Main ids plus a few close variants that Semgrep rules use.
# Variants are an ASSUMPTION of ours (documented here so it can be reviewed):
#   564 = Hibernate SQL injection (child of 89), 23/24/35/36 = path traversal variants
#   (children of 22), 80/83/85 = XSS variants (children of 79).
CWE_TO_TYPE = {
    89: "sql_injection", 564: "sql_injection",
    22: "path_traversal", 23: "path_traversal", 24: "path_traversal",
    35: "path_traversal", 36: "path_traversal",
    79: "xss", 80: "xss", 83: "xss", 85: "xss",
    78: "os_command_injection",
}

# Fallback when a rule has no CWE metadata at all: classify by rule id keywords.
RULE_ID_KEYWORDS = [
    ("sql", "sql_injection"),
    ("sqli", "sql_injection"),
    ("path-traversal", "path_traversal"),
    ("path_traversal", "path_traversal"),
    ("xss", "xss"),
    ("command-injection", "os_command_injection"),
    ("cmd-injection", "os_command_injection"),
    ("os-command", "os_command_injection"),
]

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def extract_cwe_ids(raw_cwe):
    """Accept a string, a list of strings, or None. Return a list of ints (order kept, no duplicates)."""
    if raw_cwe is None:
        return []
    items = raw_cwe if isinstance(raw_cwe, (list, tuple)) else [raw_cwe]
    ids = []
    for item in items:
        for match in _CWE_RE.findall(str(item)):
            n = int(match)
            if n not in ids:
                ids.append(n)
    return ids


def map_finding(metadata, rule_id):
    """Return (vulnerability_type, cwe_dict) for one Semgrep finding."""
    metadata = metadata or {}
    cwe_ids = extract_cwe_ids(metadata.get("cwe"))

    # 1) our own custom rules state the type explicitly
    declared = metadata.get("seniordev_type")
    if declared in TYPE_TO_CWE:
        main = TYPE_TO_CWE[declared]
        return declared, _cwe(main, "rule_metadata", True)

    # 2) a CWE found in the rule metadata and inside our scope
    for n in cwe_ids:
        if n in CWE_TO_TYPE:
            vtype = CWE_TO_TYPE[n]
            return vtype, _cwe(n, "rule_metadata", True)

    # 3) a CWE exists but is outside our 4 types (e.g. CWE-502): keep it, mark out of scope
    if cwe_ids:
        n = cwe_ids[0]
        return "other", _cwe(n, "rule_metadata", False)

    # 4) no CWE at all: try the rule id keywords
    low = rule_id.lower()
    for keyword, vtype in RULE_ID_KEYWORDS:
        if keyword in low:
            return vtype, _cwe(TYPE_TO_CWE[vtype], "custom_map", True)

    return "other", {"id": None, "name": None, "mapping_source": "unmapped", "original_id": None, "in_scope": False}


def _cwe(n, source, in_scope):
    """For an in-scope type the id is ALWAYS the main CWE of the type (e.g. CWE-564 -> CWE-89);
    the id the rule declared is kept in original_id."""
    main = TYPE_TO_CWE[CWE_TO_TYPE[n]] if in_scope and n in CWE_TO_TYPE else n
    return {"id": f"CWE-{main}", "name": CWE_NAMES.get(main), "mapping_source": source,
            "original_id": f"CWE-{n}", "in_scope": in_scope}
