"""Runs the REAL Semgrep on samples/. Skipped automatically if semgrep is not installed."""
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))
from semgrep_integration import run_semgrep, normalize  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")

EXPECTED = {   # file -> the ONLY CWE we expect in it
    "vulnerable/CommandInjectionExample.java": "CWE-78",
    "vulnerable/PathTraversalExample.java": "CWE-22",
    "vulnerable/SQLInjectionExample.java": "CWE-89",
    "vulnerable/XSSExample.java": "CWE-79",
}


@pytest.fixture(scope="module")
def out(tmp_path_factory):
    logs = tmp_path_factory.mktemp("logs")
    raw, info = run_semgrep(ROOT / "samples", [str(ROOT / "rules" / "seniordev_java.yaml")], logs_dir=logs)
    return normalize(raw, ROOT / "samples", "t", [], ["rules/seniordev_java.yaml"])


def test_each_vulnerable_sample_gets_exactly_its_cwe(out):
    found = {}
    for f in out["findings"]:
        found.setdefault(f["location"]["file"], set()).add(f["cwe"]["id"])
    assert found == {k: {v} for k, v in EXPECTED.items()}


def test_safe_samples_have_no_findings(out):
    assert not [f for f in out["findings"] if f["location"]["file"].startswith("safe/")]
