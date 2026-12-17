"""Run from the repository root: python repository_indexing/tests/run_sample_pr.py.

Add --call-graph to include Joern (requires JDK 21 and JOERN_HOME).
The temporary sample repository never changes the SeniorDev checkout.
"""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

from repository_indexing import DiffParser


BEFORE = """package sample;
public class Calculator {
    private int count;
    public void process(int n) {
        for (int i = 0; i < n; i++) {
            save(i);
        }
    }
    private void save(int value) { count += value; }
    public int total() { return count; }
    public void legacy() { count--; }
    public String label() { return "a b"; }
}
"""

AFTER = """package sample;
public class Calculator {
    private int count;
    public void process(int n) {
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                save(i + j);
            }
        }
    }
    private void save(int value) { count += value; }
    public int total() { return   count; }
    public void reset() { count = 0; }
    public String label() { return "ab"; }
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--call-graph", action="store_true")
    parser.add_argument("--joern-home", help="Joern CLI directory, or set JOERN_HOME")
    parser.add_argument("--out", type=Path,
                        default=Path(__file__).with_name("sample_pr_output.json"))
    args = parser.parse_args()
    env = dict(os.environ, GIT_AUTHOR_NAME="Sample PR", GIT_AUTHOR_EMAIL="sample@example.invalid",
               GIT_COMMITTER_NAME="Sample PR", GIT_COMMITTER_EMAIL="sample@example.invalid")
    with tempfile.TemporaryDirectory(prefix="seniordev-demo-") as temp:
        repo = Path(temp)

        def git(*arguments):
            return subprocess.run(["git", "-C", str(repo), *arguments], env=env,
                                  check=True, capture_output=True, text=True).stdout.strip()

        git("init", "-q", "-b", "main")
        source = repo / "src/main/java/sample/Calculator.java"
        source.parent.mkdir(parents=True)
        source.write_text(BEFORE, encoding="utf-8")
        git("add", ".")
        git("commit", "-qm", "Sample base")
        base = git("rev-parse", "HEAD")
        git("checkout", "-qb", "sample-pr")
        source.write_text(AFTER, encoding="utf-8")
        git("add", ".")
        git("commit", "-qm", "Sample PR changes")
        head = git("rev-parse", "HEAD")
        result = DiffParser().parse_repo(str(repo), base, head,
                                         repo="local/sample", number=1, title="Nested-loop sample PR")
        methods = {m.name: m for m in result.files[0].changed_functions}
        assert methods["process"].change_type == "modified"
        assert [loop["nesting_depth"] for loop in methods["process"].new_loops] == [1, 2]
        assert methods["legacy"].change_type == "deleted"
        assert methods["reset"].change_type == "added"
        assert methods["total"].is_trivial
        assert not methods["label"].is_trivial
        assert "save" not in methods
        if args.call_graph:
            from repository_indexing.pipeline import add_call_graph
            add_call_graph(result, str(repo), joern_home=args.joern_home)
        text = result.to_json()
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(text)
        print(f"\nPASS: sample PR checks succeeded. JSON saved to {args.out.resolve()}")


if __name__ == "__main__":
    main()
