"""Findings Aggregator: Security + Performance JSON (dry-run 01, section 5.4 / 5.6) -> Finding objects.

Accepts a file path, a parsed dict, a list, {"findings": [...]} or a demo {"cases": [{"finding": ...}]}. Both pillars are merged
into one list so the agent treats them together; group_by_method() collects findings that
touch the same method so one fix can cover them.
"""
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from ..models.finding import Finding

SKIP_STATUSES = {"filtered_unreachable", "false_positive"}   # never reach the RAG agent
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class FindingFormatError(ValueError):
    pass


def _load(src) -> list:
    if isinstance(src, (str, Path)) and Path(src).is_file():
        src = json.loads(Path(src).read_text())
    if isinstance(src, dict):
        if isinstance(src.get("findings"), list):
            return src["findings"]
        if isinstance(src.get("cases"), list):      # demo-repos/*/expected.json
            return [c["finding"] for c in src["cases"]]
        return [src]
    if isinstance(src, list):
        return src
    raise FindingFormatError(f"cannot read findings from {type(src).__name__}")


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def _method_of(symbol: Optional[str]) -> str:
    """'UserDao.findUser(String)' -> 'findUser'"""
    return (symbol or "").split("(")[0].split(".")[-1]


def _read_lines(repo_root: Optional[Path], rel: str, start: int, end: int) -> str:
    if not repo_root:
        return ""
    p = Path(repo_root) / rel
    if not p.is_file():
        return ""
    lines = p.read_text(errors="replace").splitlines()
    return "\n".join(lines[max(0, start - 1):end])


def to_finding(raw: dict, repo_root: Optional[Path] = None) -> Finding:
    fid = raw.get("finding_id", "<no finding_id>")

    def need(d, key, ctx):
        if d.get(key) in (None, ""):
            raise FindingFormatError(f"finding {fid}: missing '{ctx}{key}'")
        return d[key]

    need(raw, "finding_id", "")
    pillar = need(raw, "pillar", "")
    if pillar not in ("security", "performance"):
        raise FindingFormatError(f"finding {fid}: unknown pillar {pillar!r}")
    loc = need(raw, "location", "")
    file_path = need(loc, "file", "location.")
    start = int(need(loc, "start_line", "location."))
    end = int(loc.get("end_line") or start)
    details = dict(raw.get("details") or {})
    symbol = loc.get("symbol")

    if pillar == "security":
        ftype = _slug(details.get("type") or "security_finding")
        cwe = details.get("cwe")
        reach = details.get("reachability") or {}
        desc = f"{details.get('type', 'Security finding')}" + (f" ({cwe})" if cwe else "")
        desc += f" in {symbol or file_path}."
        if reach.get("reachable"):
            desc += f" Reachable from {reach.get('entry_point', 'an entry point')}."
    else:
        ftype = _slug(details.get("type") or "time_complexity")
        cwe = None
        desc = (f"Complexity {'regressed' if details.get('regression') else 'measured'} "
                f"from {details.get('before', '?')} to {details.get('after', '?')} in {symbol or file_path}")
        desc += f" (cost driver: {details['cost_driver']})." if details.get("cost_driver") else "."

    details.update({"symbol": symbol, "head_sha": loc.get("head_sha"),
                    "classifier_confidence": raw.get("classifier_confidence"),
                    "status_in": raw.get("status")})
    return Finding(
        finding_id=fid, finding_type=ftype, file_path=file_path, method_name=_method_of(symbol),
        line_number=start, line_end=end, description=desc,
        code_snippet=_read_lines(repo_root, file_path, start, end),
        source=pillar, cwe_id=cwe, severity=raw.get("severity"), run_id=raw.get("run_id"),
        details=details)


def aggregate(*sources, repo_root: Optional[Path] = None,
              skip_statuses: Iterable[str] = SKIP_STATUSES) -> List[Finding]:
    """Merge any number of Security/Performance sources into one ordered, de-duplicated list."""
    skip = set(skip_statuses)
    seen: Dict[str, Finding] = {}
    for src in sources:
        for raw in _load(src):
            if raw.get("status") in skip:
                continue
            f = to_finding(raw, repo_root)
            seen.setdefault(f.finding_id, f)
    return sorted(seen.values(),
                  key=lambda f: (_SEVERITY_RANK.get((f.severity or "").lower(), 9), f.source, f.finding_id))


def group_by_method(findings: List[Finding]) -> Dict[Tuple[str, str], List[Finding]]:
    groups: Dict[Tuple[str, str], List[Finding]] = {}
    for f in findings:
        groups.setdefault((f.file_path, f.method_name), []).append(f)
    return groups
