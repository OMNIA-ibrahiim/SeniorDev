import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from repository_indexing.parser import DiffParser
from repository_indexing.pipeline import add_call_graph, add_data_flow

def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()

class DataFlowIntegrationTests(unittest.TestCase):
    def test_data_flow_uses_committed_head_and_attaches_report(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            repo.mkdir()
            git(repo, "init", "-q")
            git(repo, "config", "user.email", "test@example.invalid")
            git(repo, "config", "user.name", "Test")
            source = repo / "Example.java"
            source.write_text("class Example {\n    void main() {}\n}\n")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "base")
            base = git(repo, "rev-parse", "HEAD")
            source.write_text("class Example {\n    void main() { risky(); }\n    void risky() {}\n}\n")
            git(repo, "add", ".")
            git(repo, "commit", "-qm", "head")
            head = git(repo, "rev-parse", "HEAD")
            result = DiffParser().parse_repo(str(repo), base, head)
            committed = source.read_text()
            source.write_text("uncommitted working tree content")
            report = {"analysis": "registry_driven_source_to_sink_analysis", "rules": [], "total_confirmed_candidate_flows": 0}
            seen = {}
            def fake_build(root, output, **kwargs):
                self.assertEqual((root / "Example.java").read_text(), committed)
                return {
                    "nodes": [
                        {"id": "main-id", "name": "main", "kind": "internal", "file": "Example.java", "line": 2},
                        {"id": "risky-id", "name": "risky", "kind": "internal", "file": "Example.java", "line": 3},
                    ],
                    "edges": [{"source": "main-id", "target": "risky-id", "call_name": "risky"}],
                }
            def fake_run(snapshot, output_dir, *, joern_home=None):
                seen["source"] = (Path(snapshot) / "Example.java").read_text()
                seen["output_dir"] = Path(output_dir)
                return report
            try:
                with patch("repository_indexing.pipeline.build_call_graph", side_effect=fake_build), \
                     patch("repository_indexing.data_flow.run_data_flow", side_effect=fake_run):
                    add_call_graph(result, str(repo), include_reachability=True)
                    add_data_flow(result, str(repo))
                self.assertEqual(seen["source"], committed)
                self.assertEqual(result.data_flow, report)
                self.assertIsNotNone(result.call_graph)
                self.assertEqual(result.reachability["results"][0]["status"], "REACHABLE")
                serialized = json.loads(result.to_json())
                self.assertEqual(serialized["data_flow"], report)
                self.assertIsNotNone(serialized["call_graph"])
                self.assertEqual(serialized["reachability"]["results"][0]["status"], "REACHABLE")
            finally:
                source.write_text(committed)

    def test_data_flow_script_assets_are_packaged(self):
        from repository_indexing.data_flow import _ASSETS
        self.assertTrue((_ASSETS / "config" / "security_rules_v2.json").is_file())
        self.assertTrue((_ASSETS / "src" / "smoke_test.sc").is_file())
        self.assertTrue((_ASSETS / "src" / "source_sink_analyzer.py").is_file())

if __name__ == "__main__":
    unittest.main()
