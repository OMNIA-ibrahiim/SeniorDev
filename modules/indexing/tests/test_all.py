"""End-to-end: build a real temporary git repo, change it, run DiffParser.parse_repo."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from repository_indexing import BraceJavaExtractor, TreeSitterJavaExtractor, DiffParser

V1 = '''package com.app;

import java.util.List;

public class UserService {
    private int count;

    public String findUser(String name) {
        // lookup
        return name.trim();
    }

    public void removeUser(String name) {
        count--;
    }

    public int total() {
        return count;
    }

    public void log(String s) {
        System.out.println(s);
    }

    public void log(int i) {
        System.out.println(i);
    }

    static class Helper {
        void help(int a, List<String> b) {
            System.out.println("{ not a brace");
        }
    }
}
'''

V2 = '''package com.app;

import java.util.List;
import java.util.Map;

public class UserService {
    private int count;

    public String findUser(String name) {
        // lookup
        String n = name.trim();
        return n.toLowerCase();
    }

    public int total() {
        return   count;
    }

    public void log(String s) {
        System.out.println(s);
    }

    public void log(int i) {
        System.out.println("n=" + i);
    }

    public void addUser(String name) {
        count++;
    }

    static class Helper {
        void help(int a, List<String> b) {
            System.out.println("{ not a brace");
        }
    }
}
'''


def git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env).stdout.decode().strip()


class EndToEndTests(unittest.TestCase):
    EXTRACTOR = BraceJavaExtractor
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        r = Path(cls._tmp.name)
        git(r, "init", "-q")
        svc = r / "src/main/java/com/app"
        svc.mkdir(parents=True)
        (svc / "UserService.java").write_text(V1)
        (svc / "Old.java").write_text("package com.app;\nclass Old {\n    void x() { }\n}\n")
        (svc / "Foo.java").write_text("package com.app;\nclass Foo {\n    void y() { }\n}\n")
        (r / "README.md").write_text("hello\n")
        (r / "logo.png").write_bytes(b"\x89PNG\x00\x01\x02")
        git(r, "add", "-A")
        git(r, "commit", "-q", "-m", "v1")
        cls.base = git(r, "rev-parse", "HEAD")

        (svc / "UserService.java").write_text(V2)
        (svc / "Old.java").unlink()
        (svc / "Foo.java").rename(svc / "Bar.java")          # pure rename
        (svc / "Util.java").write_text("package com.app;\npublic class Util {\n    public static int one() {\n        return 1;\n    }\n}\n")
        (r / "README.md").write_text("hello\nworld\n")
        (r / "logo.png").write_bytes(b"\x89PNG\x00\x09\x09")
        git(r, "add", "-A")
        git(r, "commit", "-q", "-m", "v2")
        cls.head = git(r, "rev-parse", "HEAD")
        cls.repo = str(r)
        cls.result = DiffParser(extractor=cls.EXTRACTOR()).parse_repo(
            cls.repo, cls.base, cls.head, repo="o/r", number=7, title="t")
        cls.files = {f.path: f for f in cls.result.files}

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def fn(self, path, qname_sig):
        f = self.files[path]
        matches = [c for c in f.changed_functions if f"{c.qualified_name}:{c.signature}" == qname_sig]
        self.assertEqual(len(matches), 1, [c.signature for c in f.changed_functions])
        return matches[0]

    SVC = "src/main/java/com/app/UserService.java"

    def test_pr_info(self):
        self.assertEqual(self.result.pr.base_sha, self.base)
        self.assertEqual(self.result.pr.head_sha, self.head)
        self.assertEqual((self.result.pr.repo, self.result.pr.number), ("o/r", 7))

    def test_file_statuses(self):
        s = {p: f.status for p, f in self.files.items()}
        self.assertEqual(s["src/main/java/com/app/Old.java"], "deleted")
        self.assertEqual(s["src/main/java/com/app/Util.java"], "added")
        self.assertEqual(s["src/main/java/com/app/Bar.java"], "renamed")
        self.assertEqual(self.files["src/main/java/com/app/Bar.java"].old_path, "src/main/java/com/app/Foo.java")

    def test_non_java_and_binary_not_analyzed(self):
        self.assertEqual(self.files["README.md"].skip_reason, "non-java")
        self.assertFalse(self.files["README.md"].analyzed)
        self.assertEqual(self.files["logo.png"].skip_reason, "binary")

    def test_pure_rename_has_no_functions(self):
        f = self.files["src/main/java/com/app/Bar.java"]
        self.assertTrue(f.analyzed)
        self.assertEqual(f.changed_functions, [])

    def test_modified_function(self):
        c = self.fn(self.SVC, "com.app.UserService.findUser:findUser(String name)")
        self.assertEqual(c.change_type, "modified")
        self.assertFalse(c.is_trivial)
        self.assertEqual(c.class_name, "UserService")
        self.assertEqual(c.new_range.start_line, 9)

    def test_added_function(self):
        c = self.fn(self.SVC, "com.app.UserService.addUser:addUser(String name)")
        self.assertEqual(c.change_type, "added")
        self.assertIsNone(c.old_range)

    def test_deleted_function(self):
        c = self.fn(self.SVC, "com.app.UserService.removeUser:removeUser(String name)")
        self.assertEqual(c.change_type, "deleted")
        self.assertIsNone(c.new_range)
        self.assertTrue(c.removed_lines)

    def test_whitespace_only_change_is_trivial(self):
        c = self.fn(self.SVC, "com.app.UserService.total:total()")
        self.assertEqual(c.change_type, "modified")
        self.assertTrue(c.is_trivial)

    def test_overload_only_changed_one(self):
        sigs = [c.signature for c in self.files[self.SVC].changed_functions if c.name == "log"]
        self.assertEqual(sigs, ["log(int i)"])

    def test_untouched_function_not_reported(self):
        names = {c.name for c in self.files[self.SVC].changed_functions}
        self.assertNotIn("help", names)

    def test_import_is_non_function_change(self):
        kinds = {(n.type, n.side): n.lines for n in self.files[self.SVC].non_function_changes}
        self.assertEqual(kinds[("import", "added")], [4])

    def test_added_file_all_functions_added(self):
        f = self.files["src/main/java/com/app/Util.java"]
        self.assertEqual([(c.name, c.change_type) for c in f.changed_functions], [("one", "added")])

    def test_totals_match_git_numstat(self):
        out = git(self.repo, "diff", "--numstat", "-M", self.base, self.head)
        adds = dels = 0
        for line in out.splitlines():
            a, d, _ = line.split("\t", 2)
            if a != "-":
                adds, dels = adds + int(a), dels + int(d)
        self.assertEqual((self.result.summary.additions, self.result.summary.deletions), (adds, dels))

    def test_json_round_trip(self):
        import json
        data = json.loads(self.result.to_json())
        self.assertEqual(data["summary"]["files_changed"], len(data["files"]))

    def test_truncation(self):
        res = DiffParser(extractor=BraceJavaExtractor(), max_files=2).parse_repo(self.repo, self.base, self.head)
        self.assertTrue(res.summary.truncated)
        self.assertEqual(res.summary.files_changed, 2)


class TreeSitterEndToEndTests(EndToEndTests):
    EXTRACTOR = TreeSitterJavaExtractor

    def test_api_on_committed_java_change(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from repository_indexing.api import router
        app = FastAPI()
        app.include_router(router)
        with TestClient(app) as client:
            response = client.post("/api/v1/diff/parse", json={
                "repo_path": self.repo, "base_sha": self.base, "head_sha": self.head})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["summary"]["functions_changed"], self.result.summary.functions_changed)

    def test_graph_pipeline_uses_committed_head(self):
        from unittest.mock import patch
        from repository_indexing.pipeline import add_call_graph
        path = Path(self.repo) / self.SVC
        committed = path.read_text()
        try:
            path.write_text("uncommitted working tree contents")
            def fake_build(root, output, **kwargs):
                self.assertEqual((root / self.SVC).read_text(), committed)
                return {"nodes": [{"id": "tool-id", "name": "findUser", "file": self.SVC,
                                    "line": 9}], "edges": []}
            with patch("repository_indexing.pipeline.build_call_graph", side_effect=fake_build):
                add_call_graph(self.result, self.repo)
            self.assertEqual(self.result.call_graph["nodes"][0]["match_status"], "matched")
        finally:
            path.write_text(committed)
    
    def test_graph_pipeline_runs_reachability(self):
        from unittest.mock import patch
        from repository_indexing.pipeline import add_call_graph

        path = Path(self.repo) / self.SVC
        committed = path.read_text()

        try:
            # Change working tree to verify that pipeline uses PR head
            path.write_text("uncommitted working tree contents")

            def fake_build(root, output, **kwargs):
                self.assertEqual(
                    (root / self.SVC).read_text(),
                    committed
                )

                return {
                    "nodes": [
                        {
                            "id": "main-id",
                            "name": "main",
                            "kind": "internal",
                        },
                        {
                            "id": "findUser-id",
                            "name": "findUser",
                            "kind": "internal",
                            "file": self.SVC,
                            "line": 9,
                        },
                        {
                            "id": "unused-id",
                            "name": "unused",
                            "kind": "internal",
                        },
                    ],
                    "edges": [
                        {
                            "source": "main-id",
                            "target": "findUser-id",
                        }
                    ],
                }

            with patch(
                "repository_indexing.pipeline.build_call_graph",
                side_effect=fake_build
            ):
                add_call_graph(
                    self.result,
                    self.repo,
                    vulnerable_method_ids=[
                        "findUser-id",
                        "unused-id",
                        "missing-id",
                    ],
                )

            results = {
                item["vulnerable_method"]: item["status"]
                for item in self.result.reachability["results"]
            }

            self.assertEqual(
                results["findUser-id"],
                "REACHABLE"
            )
            self.assertEqual(
                results["unused-id"],
                "NOT_FOUND_IN_EXTRACTED_GRAPH"
            )
            self.assertEqual(
                results["missing-id"],
                "METHOD_NOT_FOUND"
            )

        finally:
            path.write_text(committed)



if __name__ == "__main__":
    unittest.main()
