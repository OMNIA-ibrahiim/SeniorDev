"""Turn the raw Semgrep JSON into the SeniorDev standard Security output (see schemas/)."""
import hashlib
import os
import re
from collections import Counter
from pathlib import Path

from .cwe_map import map_finding

SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}      # Semgrep level -> ours
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
MAX_SNIPPET_LINES = 20


def _rel_path(path, repo_dir):
    p = Path(path)
    if p.is_absolute():
        try:
            p = p.relative_to(Path(repo_dir).resolve())
        except ValueError:
            p = Path(os.path.relpath(p, repo_dir))
    return p.as_posix()


def _snippet(repo_dir, rel_path, start, end):
    """Semgrep OSS returns the text 'requires login' instead of the code, so we read the file ourselves."""
    try:
        text = (Path(repo_dir) / rel_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    lines = text.splitlines()[start - 1:end][:MAX_SNIPPET_LINES]
    return "\n".join(lines).strip()


_LOCAL_PREFIX = re.compile(r"^.*?semgrep-community-rules\.")


def _short_rule_id(check_id):
    """Custom rules come out as '<folder>.<id>' (e.g. rules.seniordev-java-xss): keep only our id."""
    last = check_id.split(".")[-1]
    if last.startswith("seniordev-"):
        return last, "custom"
    # local community rules come out prefixed with the absolute folder path of the machine: drop it
    return _LOCAL_PREFIX.sub("", check_id), "registry"


def _finding_id(rule_id, file, start, end, snippet):
    digest = hashlib.sha1(f"{rule_id}|{file}|{start}|{end}|{snippet}".encode("utf-8")).hexdigest()
    return "F-" + digest[:12]


def _one_finding(r, repo_dir):
    extra = r.get("extra", {})
    meta = extra.get("metadata") or {}
    rule_id, rule_source = _short_rule_id(r["check_id"])
    vtype, cwe = map_finding(meta, rule_id)
    file = _rel_path(r["path"], repo_dir)
    start, end = r["start"]["line"], r["end"]["line"]
    snippet = _snippet(repo_dir, file, start, end)
    scanner_sev = extra.get("severity", "INFO")
    conf = meta.get("confidence")
    return {
        "finding_id": _finding_id(rule_id, file, start, end, snippet),
        "rule_id": rule_id,
        "rule_source": rule_source,
        "message": " ".join(str(extra.get("message", "")).split()),
        "severity": SEVERITY.get(scanner_sev, "low"),
        "scanner_severity": scanner_sev,
        "confidence": conf.lower() if isinstance(conf, str) else None,
        "vulnerability_type": vtype,
        "cwe": cwe,
        "location": {"file": file, "start_line": start, "end_line": end,
                     "start_col": r["start"].get("col"), "end_col": r["end"].get("col")},
        "snippet": snippet,
        "function_id": None,          # filled by indexing_link.enrich_with_indexing
        "in_changed_range": None,     # filled by indexing_link.enrich_with_indexing
        "also_matched_by": [],
        "raw_ref": f"results[{r.get('_index', 0)}]",
    }


def _merge_duplicates(findings):
    """Several rules often flag the same line for the same weakness (e.g. 3 SQLi rules on one query).
    Keep ONE finding per (file, line, type) and list the other rules in also_matched_by.
    """
    groups, order = {}, []
    for f in findings:
        key = (f["location"]["file"], f["location"]["start_line"], f["vulnerability_type"])
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    merged = []
    for key in order:
        group = groups[key]
        # primary = highest severity, then custom rules first (they carry our own metadata)
        group.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["rule_source"] != "custom"))
        primary = group[0]
        primary["also_matched_by"] = [g["rule_id"] for g in group[1:]]
        merged.append(primary)
    return merged, len(findings) - len(merged)


def normalize(raw, repo_dir, pr_id, rulesets, custom_rules, logs_path="", duration_s=0.0):
    """raw = parsed Semgrep JSON. Returns the standard output dict."""
    results = raw.get("results", [])
    for i, r in enumerate(results):
        r["_index"] = i

    findings = [_one_finding(r, repo_dir) for r in results]
    # Only the 4 supported vulnerability types leave this module: nothing else needs filtering before the classifier.
    kept = [f for f in findings if f["cwe"]["in_scope"]]
    dropped = len(findings) - len(kept)
    for f in kept:
        del f["cwe"]["in_scope"]
    findings, merged_count = _merge_duplicates(kept)
    findings.sort(key=lambda f: (f["location"]["file"], f["location"]["start_line"], f["rule_id"]))

    errors = []
    for e in raw.get("errors", []):
        errors.append({"file": _rel_path(e["path"], repo_dir) if e.get("path") else "",
                       "message": " ".join(str(e.get("long_msg") or e.get("message") or "").split())})

    by_cwe = Counter(f["cwe"]["id"] for f in findings if f["cwe"]["id"])
    return {
        "pr_id": pr_id,
        "status": "partial" if errors else "scanned",
        "reason_code": "scan_errors" if errors else "ok",
        "scanner": {"name": "semgrep", "version": raw.get("version", ""),
                    "rulesets": list(rulesets), "custom_rules": list(custom_rules)},
        "findings": findings,
        "summary": {
            "total": len(findings),
            "dropped_out_of_scope": dropped,
            "duplicates_merged": merged_count,
            "by_cwe": dict(sorted(by_cwe.items())),
        },
        "errors": errors,
        "logs_path": str(logs_path),
        "duration_s": duration_s,
    }


def failed_output(pr_id, reason_code, message, logs_path=""):
    """Same shape as a normal output, so the next module never has to special-case a crash."""
    return {"pr_id": pr_id, "status": "failed", "reason_code": reason_code,
            "scanner": {"name": "semgrep", "version": "", "rulesets": [], "custom_rules": []},
            "findings": [],
            "summary": {"total": 0, "dropped_out_of_scope": 0, "duplicates_merged": 0, "by_cwe": {}},
            "errors": [{"file": "", "message": message}],
            "logs_path": str(logs_path), "duration_s": 0.0}
