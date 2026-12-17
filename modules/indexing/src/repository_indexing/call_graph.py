"""Optional Joern bridge. Configure JOERN_HOME or put Joern on PATH."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("extract_call_graph.sc")


def _executable(name, joern_home=None):
    home = joern_home or os.environ.get("JOERN_HOME")
    suffix = ".bat" if os.name == "nt" else ""
    candidate = str(Path(home) / (name + suffix)) if home else shutil.which(name)
    if not candidate or not Path(candidate).is_file():
        raise FileNotFoundError(
            f"{name} not found. Set JOERN_HOME to the Joern CLI directory or add it to PATH."
        )
    return str(Path(candidate).resolve())


def run_command(command, *, cwd=None):
    # Windows executes batch files through cmd even with shell=False.
    if os.name == "nt" and any(any(c in arg for c in '%!&|<>^"\r\n') for arg in command):
        raise ValueError("Joern arguments contain unsupported Windows shell characters")
    if os.name == "nt":
        # Batch launchers split unquoted '=' even when an argument has no spaces.
        command = " ".join(f'"{arg}"' for arg in command)
    try:
        result = subprocess.run(command, capture_output=True, text=True, shell=False, cwd=cwd,
                                timeout=600)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Joern command exceeded the 600 second timeout") from exc
    if result.returncode != 0:
        raise RuntimeError(f"Joern command failed:\n{result.stdout}\n{result.stderr}")
    return result


def validate_graph(graph):
    if not isinstance(graph, dict) or not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list):
        raise ValueError("Joern output must contain nodes and edges arrays")
    ids = [node["id"] for node in graph["nodes"]]
    if len(ids) != len(set(ids)):
        raise ValueError("Joern output has duplicate node IDs")
    ids = set(ids)
    nodes_by_id = {node["id"]: node for node in graph["nodes"]}
    for edge in graph["edges"]:
        if edge["source"] not in ids or edge["target"] not in ids:
            raise ValueError("Joern output has an edge referencing a missing node")
        if edge.get("caller", edge["source"]) != edge["source"]:
            raise ValueError("Call edge caller does not match its source node")
        if edge.get("callee", edge["target"]) != edge["target"]:
            raise ValueError("Call edge callee does not match its target node")
        callee_kind = edge.get("callee_kind", edge.get("kind"))
        if callee_kind and callee_kind != nodes_by_id[edge["target"]].get("kind"):
            raise ValueError("Call edge callee kind does not match the target node")
        callsite = edge.get("callsite")
        if callsite is not None and (
            callsite.get("file") != edge.get("file")
            or callsite.get("line") != edge.get("line")
        ):
            raise ValueError("Call edge callsite does not match its evidence location")
    return graph


def build_call_graph(repository_path, output_path, *, joern_home=None):
    repository = Path(repository_path).resolve()
    output = Path(output_path).resolve()
    if not repository.is_dir():
        raise ValueError(f"Repository not found: {repository}")
    parse = _executable("joern-parse", joern_home)
    joern = _executable("joern", joern_home)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="joern-", dir=output.parent) as temp:
        cpg = Path(temp) / "cpg.bin"
        staged = Path(temp) / "graph.json"
        run_command([parse, str(repository), "-o", str(cpg)], cwd=temp)
        if not cpg.is_file():
            raise RuntimeError("Joern did not create the CPG")
        run_command([joern, "--script", str(SCRIPT),
                     "--param", f"cpgFile={cpg}", "--param", f"outFile={staged}"], cwd=temp)
        if not staged.is_file():
            raise RuntimeError("Joern did not create the graph JSON")
        graph = validate_graph(json.loads(staged.read_text(encoding="utf-8")))
        os.replace(staged, output)
    return graph


def attach_changed_methods(graph, diff_result, source_root):
    """Join on file, name and declaration line; report ambiguous joins."""
    root = Path(source_root).resolve()

    def relative_path(path):
        path = path.replace("\\", "/")
        if Path(path).is_absolute():
            try:
                path = Path(path).resolve().relative_to(root).as_posix()
            except ValueError:
                return path
        return path.removeprefix("./")

    for node in graph["nodes"]:
        node["changed_method_ids"] = []
        node["match_status"] = "not_matched"
        node["file"] = relative_path(node.get("file", ""))
        matches = [m.id for f in diff_result.files if f.path == node["file"]
                   for m in f.changed_functions if m.new_range is not None
                   and m.new_range.start_line <= node.get("line", -1) <= m.new_range.end_line
                   and (m.name == node.get("name") or
                        (node.get("name") == "<init>" and m.name == m.class_name))]
        if len(matches) == 1:
            node["changed_method_ids"] = matches
            node["match_status"] = "matched"
        elif matches:
            node["match_status"] = "ambiguous"
    for edge in graph["edges"]:
        edge["file"] = relative_path(edge.get("file", ""))
    return graph


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("output")
    parser.add_argument("--joern-home")
    args = parser.parse_args()
    build_call_graph(args.repository, args.output, joern_home=args.joern_home)
