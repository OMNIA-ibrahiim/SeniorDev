
import subprocess
import re
import json
import html
import os
import shutil
import argparse
import sys
from pathlib import Path


JOERN_PATH = os.environ.get("JOERN_PATH") or shutil.which("joern")
if not JOERN_PATH:
    raise RuntimeError("Joern was not found. Set JOERN_PATH or add Joern to PATH.")

JOERN_EXECUTABLE = Path(JOERN_PATH).expanduser().resolve()
JOERN_DIR = JOERN_EXECUTABLE.parent

BASE_DIR = Path(__file__).resolve().parent.parent

SCRIPT_PATH = BASE_DIR / "src" / "smoke_test.sc"
REGISTRY_PATH = BASE_DIR / "config" / "security_rules_v2.json"


def write_selectors(registry_path, selectors_path):

    registry = json.loads(Path(registry_path).read_text(encoding="utf-8"))
    rows = []

    for source_set in registry.get("source_sets", {}).values():
        for source in source_set.get("sources", []):
            pattern = source.get("method_full_name_regex")
            if source.get("kind") == "call_result" and pattern:
                rows.append(("source", pattern))
        annotated = source_set.get("annotated_parameters", {})
        if annotated.get("kind") == "parameter_annotation":
            names = ",".join(annotated.get("annotations", []))
            if names:
                rows.append(("parameter_annotation", names))

    for rule in registry.get("rules", []):
        for sink in rule.get("sinks", []):
            pattern = sink.get("method_full_name_regex")
            if sink.get("kind") != "call_arguments" or not pattern:
                continue
            indices = ",".join(str(index) for index in sink.get("argument_indices", []))
            minimum = sink.get("argument_index_min", "")
            rows.append(("sink", pattern, indices, str(minimum)))

    selectors_path = Path(selectors_path)
    selectors_path.parent.mkdir(parents=True, exist_ok=True)
    selectors_path.write_text(
        "".join("\t".join(row) + "\n" for row in rows),
        encoding="utf-8"
    )


def run_joern(input_path, output_dir, selectors_path):

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    command = (
        f'"{JOERN_EXECUTABLE}" '
        f'--script "{SCRIPT_PATH}" '
        f'--param "inputPath={Path(input_path).as_posix()}" '
        f'--param "outputDir={output_dir.as_posix()}" '
        f'--param "selectorsPath={Path(selectors_path).as_posix()}"'
    )

    print("Starting Joern PDG extraction...")

    result = subprocess.run(
        command,
        cwd=str(JOERN_DIR),
        shell=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    print(result.stdout)

    if result.stderr:
        print("Joern warnings:")
        print(result.stderr)

    if result.returncode != 0:
        raise RuntimeError("Joern execution failed.")

    manifest = output_dir / "methods.tsv"

    if not manifest.exists():
        raise FileNotFoundError(
            f"Method manifest not found: {manifest}"
        )

    flows_file = output_dir / "interprocedural_flows.json"
    if not flows_file.exists():
        raise FileNotFoundError(
            f"Joern whole-program flow output not found: {flows_file}"
        )

    mappings_file = output_dir / "argument_mappings.tsv"
    if not mappings_file.exists():
        raise FileNotFoundError(
            f"Joern argument-to-parameter mapping output not found: {mappings_file}"
        )

    print("Joern extraction completed.")


def parse_node_label(raw_label):

    # Convert HTML line breaks into normal newlines
    raw_label = re.sub(
        r"<BR\s*/?>",
        "\n",
        raw_label,
        flags=re.IGNORECASE
    )

    # Remove remaining HTML tags
    raw_label = re.sub(r"<[^>]+>", "", raw_label)

    # Decode HTML entities
    decoded = html.unescape(raw_label).strip()

    parts = decoded.split("\n", 1)

    header = parts[0].strip()
    code = parts[1].strip() if len(parts) > 1 else ""

    match = re.match(r"([^,]+),\s*(\d+)", header)

    if match:
        node_type = match.group(1).strip()
        line = int(match.group(2))
    else:
        node_type = header
        line = None

    return {
        "type": node_type,
        "line": line,
        "code": code
    }


def parse_dot_file(dot_file):

    dot_text = dot_file.read_text(encoding="utf-8")

    nodes = {}
    edges = []

    # Extract node declarations
    node_pattern = re.compile(
        r'^\s*"([^"]+)"\s+\[label\s*=\s*<(.*?)>\s*\]\s*$',
        re.MULTILINE
    )

    for match in node_pattern.finditer(dot_text):

        node_id = match.group(1)
        raw_label = match.group(2)

        nodes[node_id] = {
            "id": node_id,
            **parse_node_label(raw_label)
        }

    # Extract directed edges
    edge_pattern = re.compile(
        r'^\s*"([^"]+)"\s*->\s*"([^"]+)"'
        r'\s+\[\s*label\s*=\s*"([^"]*)"\s*\]\s*$',
        re.MULTILINE
    )

    for match in edge_pattern.finditer(dot_text):

        source_id = match.group(1)
        target_id = match.group(2)
        raw_label = html.unescape(match.group(3))

        dependence_match = re.match(
            r"\s*(DDG|CDG)\s*:\s*(.*)",
            raw_label
        )

        if dependence_match:
            dependence_type = dependence_match.group(1)
            variable = dependence_match.group(2).strip()
        else:
            dependence_type = "UNKNOWN"
            variable = raw_label.strip()

        edges.append({
            "from": source_id,
            "to": target_id,
            "dependence_type": dependence_type,
            "variable": variable,
            "raw_label": raw_label
        })

    return nodes, edges


def build_generic_data_flow(output_dir, project_path, json_output):

    output_dir = Path(output_dir)

    manifest = output_dir / "methods.tsv"

    methods = []

    for line in manifest.read_text(encoding="utf-8").splitlines():

        if not line.strip():
            continue

        parts = line.split("\t", 2)

        if len(parts) != 3:
            continue

        method_index, method_name, full_name = parts

        dot_file = output_dir / f"method_{int(method_index):04d}.pdg.dot"

        if not dot_file.exists():
            continue

        nodes, edges = parse_dot_file(dot_file)

        methods.append({
            "method_index": int(method_index),
            "name": method_name,
            "full_name": full_name,
            "graph_file": dot_file.name,
            "nodes": list(nodes.values()),
            "edges": edges
        })

    result = {
        "project": str(project_path),
        "analysis": "generic_data_flow",
        "graph_type": "PDG",
        "methods_analyzed": len(methods),
        "methods": methods
    }

    json_output = Path(json_output)
    json_output.parent.mkdir(parents=True, exist_ok=True)

    json_output.write_text(
        json.dumps(result, indent=4, ensure_ascii=False),
        encoding="utf-8"
    )

    total_nodes = sum(len(m["nodes"]) for m in methods)
    total_edges = sum(len(m["edges"]) for m in methods)

    print("\nGeneric Data Flow extraction completed.")
    print(f"Methods: {len(methods)}")
    print(f"Nodes: {total_nodes}")
    print(f"Edges: {total_edges}")
    print(f"JSON saved to: {json_output}")


def main():

    parser = argparse.ArgumentParser(
        description="Extract registry-driven Java data flows with Joern."
    )
    parser.add_argument(
        "project_path",
        help="Path to the Java project directory to analyze."
    )
    parser.add_argument(
        "--output-dir",
        help="Optional output directory. Defaults to outputs/runs/<project-name>."
    )
    args = parser.parse_args()

    project_path = Path(args.project_path).expanduser().resolve()
    if not project_path.exists() or not project_path.is_dir():
        parser.error(f"Java project directory does not exist: {project_path}")

    project_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", project_path.name) or "java_project"
    run_dir = (
        Path(args.output_dir).expanduser().resolve()
        if args.output_dir
        else BASE_DIR / "outputs" / "runs" / project_name
    )
    output_dir = run_dir / "pdg"
    selectors_path = run_dir / "selectors.tsv"
    json_output = run_dir / "generic_data_flow.json"

    run_dir.mkdir(parents=True, exist_ok=True)
    write_selectors(REGISTRY_PATH, selectors_path)
    run_joern(project_path, output_dir, selectors_path)
    build_generic_data_flow(output_dir, project_path, json_output)

    analyzer_path = BASE_DIR / "src" / "source_sink_analyzer.py"
    subprocess.run(
        [
            sys.executable,
            str(analyzer_path),
            "--run-dir",
            str(run_dir)
        ],
        check=True
    )


if __name__ == "__main__":
    main()
