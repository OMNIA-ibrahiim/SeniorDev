import difflib
import json
import subprocess
import os
import shutil
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from repository_indexing import DiffParser, TreeSitterJavaExtractor
from repository_indexing.api import router
from repository_indexing.call_graph import attach_changed_methods, build_call_graph, validate_graph
from repository_indexing.git_source import FileTooLarge, GitRepo
from repository_indexing.tree_sitter_parser import parse_java_source
from repository_indexing.unified_diff import parse_unified_diff


def parse_change(old, new, **kwargs):
    diff = "diff --git a/A.java b/A.java\n" + "".join(difflib.unified_diff(
        old.splitlines(True), new.splitlines(True), fromfile="a/A.java", tofile="b/A.java"))
    return DiffParser(**kwargs).parse(diff, lambda p: old, lambda p: new)


@pytest.mark.parametrize("old,new,trivial", [
    ('return "a b";', 'return "ab";', False),
    ("return 1 + 2;", "return 1+2; // comment", True),
    ("return a + +b;", "return a++ + b;", False),
    ("/* first\n middle\n */ return 1;", "/* second\n changed\n */ return 1;", True),
    ('return "// not a comment";', 'return "// changed";', False),
])
def test_trivial_changes_respect_java_tokens(old, new, trivial):
    result = parse_change(f"class A {{\n int f() {{\n {old}\n }}\n}}\n",
                          f"class A {{\n int f() {{\n {new}\n }}\n}}\n")
    method = result.files[0].changed_functions[0]
    assert method.is_trivial is trivial
    assert old in method.old_source
    assert new in method.new_source


def test_extractor_failure_is_isolated():
    class Broken:
        def extract(self, src):
            raise ValueError("broken Java")
    result = parse_change("class A {}\n", "class A { int x; }\n", extractor=Broken())
    assert "broken Java" in result.files[0].parse_error
    assert not result.files[0].analyzed
    assert result.files[0].hunks
    assert not result.files[0].changed_functions


def test_reader_failure_does_not_stop_other_files():
    text = ""
    for name in ["A", "B"]:
        text += f"diff --git a/{name}.java b/{name}.java\n--- a/{name}.java\n+++ b/{name}.java\n@@ -1 +1 @@\n-class {name} {{}}\n+class {name} {{ int x; }}\n"
    def read(path):
        if path == "A.java":
            raise OSError("unreadable")
        return "class B { int x; }\n"
    result = DiffParser().parse(text, read, read)
    assert "unreadable" in result.files[0].parse_error
    assert result.files[1].analyzed


def test_size_limit_uses_bytes_and_marks_truncation():
    old = "class A {}\n"
    new = "class A { String s = \"" + "é" * 30 + "\"; }\n"
    result = parse_change(old, new, max_file_bytes=len(new) + 1)
    assert result.files[0].skip_reason == "too-large"
    assert result.summary.truncated


def test_build_sources_excluded():
    diff = "diff --git a/target/src/A.java b/target/src/A.java\n--- a/target/src/A.java\n+++ b/target/src/A.java\n@@ -1 +1 @@\n-old\n+new\n"
    result = DiffParser().parse(diff, lambda p: "old", lambda p: "new")
    assert result.files[0].skip_reason == "excluded-directory"


def test_quoted_binary_path_retained():
    result = parse_unified_diff('diff --git "a/a\\tb.java" "b/a\\tb.java"\nBinary files "a/a\\tb.java" and "b/a\\tb.java" differ\n')
    assert result[0].old_path == result[0].new_path == "a\tb.java"


def test_shared_method_ids_and_nested_attribution():
    source = '''package p;
class Outer {
 Outer() {}
 void f(String a[], String... rest) {}
 void g(){ class L {void run(){for(;;){foo();}}} }
 Runnable x=new Runnable(){public void run(){bar();}};
 Runnable y=new Runnable(){public void run(){baz();}};
}
record R(int n) {R { if(n<0) throw new RuntimeException(); }}
'''
    extracted = TreeSitterJavaExtractor().extract(source).methods
    metadata = parse_java_source(source)
    assert {m.key for m in extracted} == {m["id"] for m in metadata["methods"]}
    assert len({m.key for m in extracted}) == len(extracted)
    assert "p.Outer.f(String[],String...)" in {m.key for m in extracted}
    assert "p.R.R(int)" in {m.key for m in extracted}
    outer = next(m for m in extracted if m.name == "g")
    assert not outer.loops and not outer.method_calls
    assert sum(len(m.loops) for m in extracted) == 1
    assert sum(m["kind"] == "constructor" for m in metadata["methods"]) == 2


def test_same_line_overloads_keep_distinct_parameters():
    metadata = parse_java_source("class A {void f(int n){} void f(String s){}}")
    assert [m["id"] for m in metadata["methods"]] == ["A.f(int)", "A.f(String)"]


def test_modified_method_retains_old_and_new_structure():
    result = parse_change("class A {\n void f(){ save(); }\n}\n",
                          "class A {\n void f(){ for(;;){ save(); } }\n}\n")
    method = result.files[0].changed_functions[0]
    assert method.old_loops == []
    assert method.new_loops[0]["nesting_depth"] == 1
    assert method.old_method_calls[0]["loop_depth_at_call"] == 0
    assert method.new_method_calls[0]["loop_depth_at_call"] == 1


def test_api_starts_and_reports_bad_repository():
    app = FastAPI()
    app.include_router(router)
    with TestClient(app) as client:
        assert client.get("/openapi.json").status_code == 200
        response = client.post("/api/v1/diff/parse", json={
            "repo_path": "does-not-exist", "base_sha": "main", "head_sha": "HEAD"})
        assert response.status_code == 400


def test_joern_stages_unique_outputs_and_validates(tmp_path, monkeypatch):
    import repository_indexing.call_graph as bridge
    repository = tmp_path / "repo with spaces"
    repository.mkdir()
    monkeypatch.setattr(bridge, "_executable", lambda name, home: name)
    cpg_paths = []
    def fake_run(command, **kwargs):
        if command[0] == "joern-parse":
            cpg = Path(command[-1])
            cpg_paths.append(cpg)
            cpg.write_bytes(b"fixture")
        else:
            Path(command[-1].removeprefix("outFile=")).write_text('{"nodes":[],"edges":[]}')
    monkeypatch.setattr(bridge, "run_command", fake_run)
    output = tmp_path / "graph.json"
    for _ in range(2):
        assert build_call_graph(repository, output) == {"nodes": [], "edges": []}
    assert cpg_paths[0] != cpg_paths[1]
    assert all(not p.exists() for p in cpg_paths)
    assert json.loads(output.read_text()) == {"nodes": [], "edges": []}
    with pytest.raises(ValueError, match="missing node"):
        validate_graph({"nodes": [], "edges": [{"source": "a", "target": "b"}]})


def test_stale_graph_is_not_accepted(tmp_path, monkeypatch):
    import repository_indexing.call_graph as bridge
    output = tmp_path / "graph.json"
    output.write_text("old result")
    monkeypatch.setattr(bridge, "_executable", lambda name, home: name)
    monkeypatch.setattr(bridge, "run_command", lambda command, **kwargs: None)
    with pytest.raises(RuntimeError, match="CPG"):
        build_call_graph(tmp_path, output)
    assert output.read_text() == "old result"


@pytest.mark.skipif(os.name != "nt", reason="Windows batch quoting")
def test_windows_batch_parameters_keep_equals(monkeypatch):
    import repository_indexing.call_graph as bridge
    commands = []
    def fake_run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
    monkeypatch.setattr(bridge.subprocess, "run", fake_run)
    bridge.run_command([r"E:\joern-cli\joern.bat", "--param", "cpgFile=sample.bin"])
    assert '"cpgFile=sample.bin"' in commands[0]


def test_graph_join_preserves_tool_id(tmp_path):
    result = parse_change("class A {\n void f(){}\n}\n", "class A {\n void f(){save();}\n}\n")
    graph = {"nodes": [{"id": "joern-id", "file": str(tmp_path / "A.java"),
                         "line": 2, "name": "f"}], "edges": []}
    attach_changed_methods(graph, result, tmp_path)
    assert graph["nodes"][0]["id"] == "joern-id"
    assert graph["nodes"][0]["changed_method_ids"] == ["A.f()"]


def test_git_file_limit_prevents_blob_loading(tmp_path, monkeypatch):
    repo = object.__new__(GitRepo)
    calls = []
    def fake_run(*args, **kwargs):
        calls.append(args[0])
        return subprocess.CompletedProcess(args, 0, stdout=b"999", stderr=b"")
    monkeypatch.setattr(repo, "_run", fake_run)
    with pytest.raises(FileTooLarge):
        repo.read_file("HEAD", "A.java", max_bytes=50)
    assert calls == ["cat-file"]


def test_missing_source_is_not_reported_as_method_addition():
    diff = "diff --git a/A.java b/A.java\n--- a/A.java\n+++ b/A.java\n@@ -1 +1 @@\n-class A {}\n+class A { void f(){} }\n"
    result = DiffParser().parse(diff, lambda p: None, lambda p: "class A { void f(){} }")
    assert not result.files[0].analyzed
    assert "could not read base" in result.files[0].parse_error
    assert not result.files[0].changed_functions


def test_conditions_and_generic_interface_metadata():
    result = parse_java_source("class A implements Pair<String,Integer>, Runnable { void f(){ if(true) save(); } }")
    assert result["classes"][0]["implements"] == ["Pair<String,Integer>", "Runnable"]
    assert result["methods"][0]["conditions"][0]["type"] == "if_statement"


@pytest.mark.skipif(not (os.environ.get("JOERN_HOME") or shutil.which("joern")),
                    reason="Joern not installed; set JOERN_HOME to enable Java graph integration")
def test_real_joern_java_graph(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    shutil.copyfile(Path(__file__).parent / "call_graph" / "Example.java", source / "Example.java")
    graph = build_call_graph(source, tmp_path / "graph.json")
    internal = [node for node in graph["nodes"] if node["kind"] == "internal"]
    assert any(node["name"] == "run" for node in internal)
    assert sum(node["name"] == "helper" for node in internal) == 2
    assert any(edge["call_name"] == "helper" and edge["kind"] == "internal" for edge in graph["edges"])
