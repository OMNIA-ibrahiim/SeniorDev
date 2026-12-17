"""Command-line interface for parsing repository diffs."""
import argparse
import sys

from .git_source import GitError
from .parser import DiffParser


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="diff-parser",
        description="Parse a PR diff into changed files and functions.",
    )
    parser.add_argument("--repo", required=True, help="path to a local git checkout")
    parser.add_argument("--base", required=True, help="base commit or branch")
    parser.add_argument("--head", required=True, help="head commit or branch")
    parser.add_argument("--out", help="write JSON here instead of stdout")
    parser.add_argument("--max-files", type=int, default=300)
    parser.add_argument("--call-graph", action="store_true", help="also index the committed head with Joern")
    parser.add_argument("--data-flow", action="store_true", help="analyze source-to-sink data flows in the committed head with Joern")
    parser.add_argument("--reachability", action="store_true", help="check whether changed methods are reachable from main; also builds the call graph")
    parser.add_argument("--joern-home", help="Joern CLI directory (or set JOERN_HOME)")
    parser.add_argument("--changed-functions-only", action="store_true",
                        help="write a focused JSON report with evidence attached to each changed function")
    parser.add_argument("--repo-name", help="repository label for the focused report, e.g. owner/name")
    parser.add_argument("--pr-number", type=int, help="pull request number for the focused report")
    parser.add_argument("--pr-title", help="pull request title for the focused report")
    args = parser.parse_args()
    try:
        result = DiffParser(max_files=args.max_files).parse_repo(
            args.repo, args.base, args.head
        )
        if args.call_graph or args.reachability:
            from .pipeline import add_call_graph
            add_call_graph(
                result, args.repo,
                include_reachability=args.reachability,
                joern_home=args.joern_home,
            )
        if args.data_flow:
            from .pipeline import add_data_flow
            add_data_flow(result, args.repo, joern_home=args.joern_home)
    except (GitError, OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.changed_functions_only:
        from .changed_function_report import build_changed_function_report
        text = build_changed_function_report(
            result,
            repo=args.repo_name,
            number=args.pr_number,
            title=args.pr_title,
        )
    else:
        text = result.to_json()
    if args.out:
        with open(args.out, "w", encoding="utf-8") as output_file:
            output_file.write(text)
    else:
        print(text)
    return 0
