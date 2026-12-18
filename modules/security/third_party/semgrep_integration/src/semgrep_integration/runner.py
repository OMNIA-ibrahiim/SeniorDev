"""Run Semgrep on a repository (or only on some files) and save the raw JSON."""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


class SemgrepError(RuntimeError):
    pass


def _semgrep_command():
    exe = shutil.which("semgrep")
    if exe:
        return [exe]
    # fallback: the semgrep script sits next to python (typical inside a .venv)
    scripts = Path(sys.executable).parent
    for name in ("semgrep.exe", "semgrep"):
        candidate = scripts / name
        if candidate.exists():
            return [str(candidate)]
    raise SemgrepError("semgrep was not found. Activate the .venv or run: python -m pip install semgrep")


def run_semgrep(repo_dir, configs, files=None, logs_dir="logs", timeout_s=600):
    """Run Semgrep and return (raw_json_dict, info_dict).

    repo_dir : folder to scan (paths in the result are relative to it)
    configs  : list of rule sources, e.g. ["rules/seniordev_java.yaml", "p/java"]
    files    : optional list of paths (relative to repo_dir). If given, ONLY these are scanned
               (this is how we scan only the files changed by a PR).
    """
    repo_dir = Path(repo_dir).resolve()
    if files is not None and len(files) == 0:
        return {"results": [], "errors": [], "version": ""}, {
            "duration_s": 0.0, "logs_path": str(logs_dir), "command": []
        }
    logs_dir = Path(logs_dir)
    logs_dir.mkdir(parents=True, exist_ok=True)
    raw_path = logs_dir / "semgrep_raw.json"

    cmd = _semgrep_command() + [
        "scan", "--json", "--quiet",
        "--metrics=off", "--disable-version-check",
        "--output", str(raw_path.resolve()),
    ]
    for cfg in configs:
        cmd += ["--config", str(Path(cfg).resolve()) if Path(cfg).exists() else cfg]
    cmd += list(files) if files is not None else ["."]

    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")  # avoids Windows encoding errors
    started = time.time()
    try:
        proc = subprocess.run(cmd, cwd=repo_dir, env=env, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        raise SemgrepError(f"semgrep timed out after {timeout_s}s") from exc
    duration = round(time.time() - started, 3)

    (logs_dir / "semgrep_stderr.log").write_text(proc.stderr or "", encoding="utf-8")

    # exit code 0 = ok. Semgrep returns 1 only with --error, so 1+ here means a real failure.
    if proc.returncode != 0 or not raw_path.exists():
        raise SemgrepError(f"semgrep failed (exit {proc.returncode}). See {logs_dir / 'semgrep_stderr.log'}")

    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    return raw, {"duration_s": duration, "logs_path": str(logs_dir), "command": cmd}
