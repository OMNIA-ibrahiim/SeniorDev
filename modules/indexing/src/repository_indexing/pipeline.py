"""Optional PR head graph integration using an immutable Git snapshot."""

import io
import tempfile
import zipfile
from pathlib import Path

from .call_graph import attach_changed_methods, build_call_graph
from .Reachability import run_reachability
from .git_source import GitRepo


def add_call_graph(result,repo_path,*,vulnerable_method_ids=None,entry_point_ids=None,include_reachability=False,joern_home=None):
    git = GitRepo(repo_path)
    with tempfile.TemporaryDirectory(prefix="seniordev-pr-") as temp:
        root = Path(temp) / "source"
        root.mkdir()
        graph_file = Path(temp) / "graph.json"
        # Step 1: Extract immutable PR head snapshot
        archive = git._run("archive","--format=zip",result.pr.head_sha).stdout
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            for entry in zipped.infolist():
                target = (root / entry.filename).resolve()
                if not target.is_relative_to(root.resolve()):
                    raise ValueError(
                        "Git archive path escapes the snapshot"
                    )

            zipped.extractall(root)
        # Step 2: Build Call Graph using Joern
        graph = build_call_graph(root,graph_file,joern_home=joern_home)

        # Step 3: Attach Changed Methods

        result.call_graph = attach_changed_methods(graph,result,root)

        # Step 4: Run Reachability Analysis

        if include_reachability and vulnerable_method_ids is None:
            vulnerable_method_ids = [
                node["id"]
                for node in result.call_graph["nodes"]
                if node.get("kind") == "internal"
                and node.get("match_status") == "matched"
            ]

        if vulnerable_method_ids is not None:
            result.reachability = run_reachability(
                result.call_graph,
                vulnerable_method_ids,
                entry_point_ids
            )

    return result


def add_data_flow(result, repo_path, *, joern_home=None):
    """Analyze the immutable PR head snapshot and attach its source/sink report."""
    from .data_flow import run_data_flow

    git = GitRepo(repo_path)
    with tempfile.TemporaryDirectory(prefix="seniordev-dataflow-") as temp:
        root = Path(temp) / "source"
        root.mkdir()
        archive = git._run("archive", "--format=zip", result.pr.head_sha).stdout
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            root_resolved = root.resolve()
            for entry in zipped.infolist():
                target = (root / entry.filename).resolve()
                if not target.is_relative_to(root_resolved):
                    raise ValueError("Git archive path escapes the snapshot")
            zipped.extractall(root)
        report = run_data_flow(root, Path(temp) / "analysis", joern_home=joern_home)
    result.data_flow = report
    return result
