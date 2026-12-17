"""Run the vendored Joern source-to-sink analyzer on a source snapshot."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

_ASSETS = Path(__file__).with_name("dataflow")
_RUNNER = _ASSETS / "src" / "joern_runner.py"

def _joern_executable(joern_home: str | None = None) -> str:
    home = joern_home or os.environ.get("JOERN_HOME")
    if home:
        base = Path(home)
        for name in ("joern.bat", "joern", "joern.cmd"):
            candidate = base / name
            if candidate.is_file():
                return str(candidate.resolve())
        raise FileNotFoundError(f"Joern executable not found in {home}")
    executable = shutil.which("joern")
    if not executable:
        raise FileNotFoundError("Joern was not found; set JOERN_HOME or add joern to PATH")
    return executable

def run_data_flow(source_root: str | Path, output_dir: str | Path, *, joern_home: str | None = None) -> dict:
    """Run Joern and return the registry-driven source/sink flow report."""
    source_root = Path(source_root).resolve()
    output_dir = Path(output_dir).resolve()
    if not source_root.is_dir():
        raise ValueError(f"Source snapshot not found: {source_root}")
    joern = _joern_executable(joern_home)
    output_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["JOERN_PATH"] = joern
    command = [sys.executable, str(_RUNNER), str(source_root), "--output-dir", str(output_dir)]
    completed = subprocess.run(command, capture_output=True, text=True, env=env)
    if completed.returncode:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(f"Data-flow analysis failed: {detail}")
    report_path = output_dir / "source_sink_flows.json"
    if not report_path.is_file():
        raise RuntimeError("Data-flow analyzer did not create source_sink_flows.json")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("rules"), list):
        raise ValueError("Data-flow report has an unexpected structure")
    return report
