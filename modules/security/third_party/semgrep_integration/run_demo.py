"""Demo: scan the samples folder, standardize, map to CWE, save JSON.

Run from the project root: python run_demo.py (project + bundled community rules). Use --no-community for project rules only.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))
from semgrep_integration import run_semgrep, normalize  # noqa: E402
from semgrep_integration.normalize import failed_output  # noqa: E402
from semgrep_integration.runner import SemgrepError  # noqa: E402
from semgrep_integration.config import resolve_configs  # noqa: E402

ROOT = Path(__file__).parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(ROOT / "samples"), help="folder to scan")
    ap.add_argument("--pr-id", default="demo-pr-1")
    ap.add_argument("--registry", action="store_true", help="add p/java registry rules (internet)")
    ap.add_argument("--community", default=None, help="override bundled community rules with a local rules folder")
    ap.add_argument("--no-community", action="store_true", help="use only the project custom rules")
    ap.add_argument("--no-custom", action="store_true", help="do not use our custom rules")
    ap.add_argument("--out", default=str(ROOT / "output" / "semgrep_findings.json"))
    args = ap.parse_args()

    configs, custom, rulesets = resolve_configs(ROOT, args.no_custom, args.no_community, args.community, args.registry)
    logs = ROOT / "logs"

    try:
        raw, info = run_semgrep(args.repo, configs, logs_dir=logs)
        out = normalize(raw, args.repo, args.pr_id, rulesets, custom,
                        logs_path=info["logs_path"], duration_s=info["duration_s"])
    except SemgrepError as exc:
        out = failed_output(args.pr_id, "semgrep_failed", str(exc), logs)

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"status={out['status']}  total={out['summary']['total']}  dropped_out_of_scope={out['summary']['dropped_out_of_scope']}  "
          f"merged={out['summary']['duplicates_merged']}  by_cwe={out['summary']['by_cwe']}")
    for f in out["findings"]:
        loc = f["location"]
        print(f"  {f['cwe']['id'] or '-':8} {f['vulnerability_type']:22} {loc['file']}:{loc['start_line']:<4} {f['rule_id']}")
    print("saved:", args.out)


if __name__ == "__main__":
    main()
