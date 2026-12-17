
import json
import csv
import re
import argparse
from pathlib import Path
from collections import defaultdict, deque


# ==========================================
# 1. Paths
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

REGISTRY_PATH = BASE_DIR / "config" / "security_rules_v2.json"

RUN_DIR = BASE_DIR / "outputs"
CALLS_PATH = RUN_DIR / "pdg" / "calls.tsv"
GRAPH_PATH = RUN_DIR / "generic_data_flow.json"
OUTPUT_PATH = RUN_DIR / "source_sink_flows.json"
JOERN_FLOWS_PATH = RUN_DIR / "pdg" / "interprocedural_flows.json"
PARAMETER_FLOWS_PATH = RUN_DIR / "pdg" / "parameter_flows.json"
PARAMETERS_PATH = RUN_DIR / "pdg" / "parameters.tsv"
ARGUMENT_MAPPINGS_PATH = RUN_DIR / "pdg" / "argument_mappings.tsv"


def configure_run_dir(run_dir):
    global RUN_DIR, CALLS_PATH, GRAPH_PATH, OUTPUT_PATH, JOERN_FLOWS_PATH
    global PARAMETER_FLOWS_PATH, PARAMETERS_PATH, ARGUMENT_MAPPINGS_PATH

    RUN_DIR = Path(run_dir).expanduser().resolve()
    CALLS_PATH = RUN_DIR / "pdg" / "calls.tsv"
    GRAPH_PATH = RUN_DIR / "generic_data_flow.json"
    OUTPUT_PATH = RUN_DIR / "source_sink_flows.json"
    JOERN_FLOWS_PATH = RUN_DIR / "pdg" / "interprocedural_flows.json"
    PARAMETER_FLOWS_PATH = RUN_DIR / "pdg" / "parameter_flows.json"
    PARAMETERS_PATH = RUN_DIR / "pdg" / "parameters.tsv"
    ARGUMENT_MAPPINGS_PATH = RUN_DIR / "pdg" / "argument_mappings.tsv"


# ==========================================
# 2. Load JSON
# ==========================================

def load_json(path):

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def load_joern_flows():
    """Index Joern's whole-program paths by source call and sink argument IDs."""
    indexed = defaultdict(list)
    for path in (JOERN_FLOWS_PATH, PARAMETER_FLOWS_PATH):
        if not path.exists():
            continue
        for flow in load_json(path):
            elements = flow.get("elements", [])
            if len(elements) < 2:
                continue

            source_id = elements[0].get("_id", elements[0].get("id"))
            sink_id = elements[-1].get("_id", elements[-1].get("id"))
            if source_id is None or sink_id is None:
                continue

            indexed[(str(source_id), str(sink_id))].append(elements)

    return indexed


# ==========================================
# 3. Load Calls and Arguments
# ==========================================

def load_calls():

    calls = []

    with open(
        CALLS_PATH,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file, delimiter="\t")

        for row in reader:

            arguments = []

            for item in (row.get("arguments") or "").split(" || "):

                if not item.strip():
                    continue

                parts = item.split(":", 2)

                if len(parts) != 3:
                    continue

                arguments.append({
                    "argument_index": int(parts[0]),
                    "node_id": parts[1],
                    "code": parts[2]
                })

            calls.append({
                "call_id": row["call_id"],
                "name": row["name"],
                "method_full_name": row["method_full_name"],
                "code": row["code"],
                "line": int(row["line"]) if row.get("line", "").lstrip("-").isdigit() else 0,
                "arguments": arguments,
                "caller_method_full_name": row.get("caller_method_full_name", ""),
                "filename": row.get("filename", "")
            })

    return calls


def load_parameters():
    if not PARAMETERS_PATH.exists():
        return []
    with open(PARAMETERS_PATH, "r", encoding="utf-8-sig", newline="") as file:
        rows = csv.DictReader(file, delimiter="\t")
        return [
            {
                "parameter_id": row["parameter_id"],
                "name": row["name"],
                "method_full_name": row["method_full_name"],
                "filename": row["filename"],
                "parameter_line": int(row["parameter_line"])
                    if row.get("parameter_line", "").lstrip("-").isdigit() else 0,
                "method_line": int(row["method_line"])
                    if row.get("method_line", "").lstrip("-").isdigit() else 0,
                "annotations": [name for name in row.get("annotations", "").split(",") if name],
            }
            for row in rows
        ]


def load_argument_mappings():
    if not ARGUMENT_MAPPINGS_PATH.exists():
        return []
    with open(ARGUMENT_MAPPINGS_PATH, "r", encoding="utf-8-sig", newline="") as file:
        rows = csv.DictReader(file, delimiter="\t")
        return [
            {
                "call_id": row["call_id"],
                "caller_method_full_name": row["caller_method_full_name"],
                "callee_method_full_name": row["callee_method_full_name"],
                "filename": row["filename"],
                "call_line": int(row["call_line"]) if row.get("call_line", "").lstrip("-").isdigit() else 0,
                "argument_index": int(row["argument_index"]),
                "argument_id": row["argument_id"],
                "argument_code": row["argument_code"],
                "parameter_id": row["parameter_id"],
                "parameter_name": row["parameter_name"],
                "parameter_index": int(row["parameter_index"]),
                "parameter_line": int(row["parameter_line"]) if row.get("parameter_line", "").lstrip("-").isdigit() else 0,
            }
            for row in rows
        ]


# ==========================================
# 4. Regex Matching
# ==========================================

def matches_regex(value, pattern):

    try:
        return re.search(pattern, value) is not None

    except re.error as error:
        raise ValueError(
            f"Invalid regex: {pattern}\n{error}"
        )


def normalize(value):

    return re.sub(r"\s+", "", str(value or ""))


# ==========================================
# 5. Match Sources
# ==========================================

def match_sources(registry, calls, parameters=None):

    source_sets = registry.get("source_sets", {})

    all_sources = {}

    for source_set_name, source_set in source_sets.items():

        matched = {}

        for definition in source_set.get("sources", []):

            if definition.get("kind") != "call_result":
                continue

            pattern = definition.get(
                "method_full_name_regex"
            )

            if not pattern:
                continue

            for call in calls:

                if matches_regex(
                    call["method_full_name"],
                    pattern
                ):

                    matched[call["call_id"]] = {
                        "source_set": source_set_name,
                        "call_id": call["call_id"],
                        "name": call["name"],
                        "method_full_name": call["method_full_name"],
                        "caller_method_full_name": call.get("caller_method_full_name", ""),
                        "filename": call.get("filename", ""),
                        "source_kind": "call_result",
                        "code": call["code"],
                        "line": call["line"]
                    }

        annotation_config = source_set.get("annotated_parameters", {})
        expected_annotations = {
            str(name).rsplit(".", 1)[-1]
            for name in annotation_config.get("annotations", [])
        }
        for parameter in parameters or []:
            actual_annotations = {
                str(name).rsplit(".", 1)[-1]
                for name in parameter.get("annotations", [])
            }
            if expected_annotations & actual_annotations:
                parameter_id = str(parameter["parameter_id"])
                matched[parameter_id] = {
                    "source_set": source_set_name,
                    "call_id": parameter_id,
                    "source_kind": "annotated_parameter",
                    "name": parameter["name"],
                    "method_full_name": parameter["method_full_name"],
                    "code": parameter["name"],
                    "line": parameter.get("parameter_line") or parameter["method_line"],
                    "filename": parameter["filename"],
                    "source_kind": "annotated_parameter",
                    "annotations": parameter["annotations"],
                }

        all_sources[source_set_name] = list(
            matched.values()
        )

    return all_sources


# ==========================================
# 6. Match Sinks and Select Arguments
# ==========================================

def match_sinks(rule, calls):

    matched_sinks = {}

    for definition in rule.get("sinks", []):

        if definition.get("kind") != "call_arguments":
            continue

        pattern = definition.get(
            "method_full_name_regex"
        )

        if not pattern:
            continue

        allowed_indices = set(
            definition.get("argument_indices", [])
        )

        minimum_index = definition.get(
            "argument_index_min"
        )

        for call in calls:

            if not matches_regex(
                call["method_full_name"],
                pattern
            ):
                continue

            for argument in call["arguments"]:

                index = argument["argument_index"]

                selected = index in allowed_indices

                if (
                    minimum_index is not None
                    and index >= minimum_index
                ):
                    selected = True

                if not selected:
                    continue

                key = (
                    call["call_id"],
                    argument["node_id"]
                )

                matched_sinks[key] = {
                    "call_id": call["call_id"],
                    "name": call["name"],
                    "method_full_name": call["method_full_name"],
                    "call_code": call["code"],
                    "line": call["line"],
                    "filename": call.get("filename", ""),
                    "caller_method_full_name": call.get("caller_method_full_name", ""),
                    "argument_index": index,
                    "argument_node_id": argument["node_id"],
                    "argument_code": argument["code"],
                    "role": definition.get("role", "vulnerability_sink")
                }

    return list(matched_sinks.values())


# ==========================================
# 7. Find Methods Containing Source and Sink
# ==========================================

def index_methods(graph):

    node_to_methods = defaultdict(list)

    for method in graph.get("methods", []):

        for node in method.get("nodes", []):

            node_to_methods[node["id"]].append(method)

    return node_to_methods


# ==========================================
# 8. Build DDG Adjacency
# ==========================================

def build_adjacency(method):

    adjacency = defaultdict(list)
    edge_lookup = defaultdict(list)

    for edge in method.get("edges", []):

        if edge.get("dependence_type") != "DDG":
            continue

        source = edge["from"]
        target = edge["to"]

        adjacency[source].append(target)

        edge_lookup[(source, target)].append(edge)

    return adjacency, edge_lookup


# ==========================================
# 9. BFS: Source-to-Sink Path
# ==========================================

def find_ddg_path(method, source_id, sink_id):

    adjacency, edge_lookup = build_adjacency(method)

    queue = deque([
        (source_id, [source_id])
    ])

    visited = {source_id}

    while queue:

        current, path = queue.popleft()

        if current == sink_id:

            path_edges = []

            for source, target in zip(
                path,
                path[1:]
            ):

                path_edges.extend(
                    edge_lookup[(source, target)]
                )

            return path, path_edges

        for neighbor in adjacency.get(current, []):

            if neighbor in visited:
                continue

            visited.add(neighbor)

            queue.append((
                neighbor,
                path + [neighbor]
            ))

    return None, None


# ==========================================
# 10. Verify Sink Argument Dependency
# ==========================================

def verify_sink_argument(method, sink):

    sink_argument_id = str(sink["argument_node_id"])

    expected_argument = normalize(
        sink["argument_code"]
    )

    incoming_edges = [

        edge
        for edge in method.get("edges", [])

        if (
            edge.get("dependence_type") == "DDG"
            and str(edge.get("to")) == sink_argument_id
        )
    ]

    matching_edges = [

        edge
        for edge in incoming_edges

        if normalize(
            edge.get("variable", "")
        ) == expected_argument
    ]

    return matching_edges


# ==========================================
# 11. Get Node Information
# ==========================================

def get_path_nodes(method, path):

    nodes = {
        node["id"]: node
        for node in method.get("nodes", [])
    }

    result = []

    for node_id in path:

        node = nodes.get(node_id)

        if node:

            result.append({
                "node_id": node_id,
                "type": node.get("type"),
                "code": node.get("code"),
                "line": node.get("line")
            })

    return result


def sanitizer_matches(rule, path_elements):
    """Return sanitizer APIs actually present on this flow path.

    Description-only sanitizer entries are intentionally not treated as proof
    that a path was sanitized; they need a separate semantic model.
    """
    matches = []
    sanitizers = rule.get("sanitizers", [])

    for element in path_elements:
        method_full_name = element.get("methodFullName", "")
        if not method_full_name:
            continue

        for definition in sanitizers:
            pattern = definition.get("method_full_name_regex")
            if pattern and matches_regex(method_full_name, pattern):
                item = {
                    "description": definition.get("description"),
                    "method_full_name": method_full_name,
                    "code": element.get("code"),
                    "line": element.get("lineNumber")
                }
                if item not in matches:
                    matches.append(item)

    return matches


def joern_path_nodes(path_elements):
    nodes = []
    for element in path_elements:
        nodes.append({
            "node_id": str(element.get("_id", element.get("id", ""))),
            "type": element.get("_label"),
            "code": element.get("code"),
            "line": element.get("lineNumber"),
            "method_full_name": element.get("methodFullName")
        })
    return nodes


# ==========================================
# 12. Analyze Source-to-Sink Flows
# ==========================================

def flow_argument_mapping_evidence(path_elements, source, argument_mappings):
    parameter_ids = {
        str(element.get("_id", element.get("id", "")))
        for element in path_elements
        if element.get("_label") == "METHOD_PARAMETER_IN"
    }
    matched = [
        mapping for mapping in (argument_mappings or [])
        if str(mapping.get("parameter_id")) in parameter_ids
    ]
    path_code = " ".join(str(element.get("code") or "") for element in path_elements)
    source_name = str(source.get("name") or "")
    source_to_same_parameter = any(
        mapping.get("parameter_name") == source_name
        and normalize(mapping.get("argument_code")) == normalize(source_name)
        for mapping in matched
    )
    action_mapping = next((
        mapping for mapping in matched
        if mapping.get("parameter_name") == "action"
    ), None)
    source_is_in_path = bool(source_name and re.search(rf"\b{re.escape(source_name)}\b", path_code))
    query_is_in_path = bool(re.search(r"\bquery\b", path_code))
    verified = bool(source_to_same_parameter and action_mapping and source_is_in_path and query_is_in_path)
    return {
        "status": "VERIFIED_BY_CPG_ARGUMENT_INDEX" if verified else "NOT_VERIFIED",
        "source_parameter": source_name,
        "target_parameter": "action",
        "source_parameter_forwarding": next((mapping for mapping in matched
            if mapping.get("parameter_name") == source_name
            and normalize(mapping.get("argument_code")) == normalize(source_name)), None),
        "query_to_action_mapping": action_mapping,
        "source_and_query_observed_in_joern_path": source_is_in_path and query_is_in_path,
        "mappings_used": matched,
    }


def transformation_observations(path_elements):
    observations = []
    for element in path_elements:
        method_full_name = str(element.get("methodFullName") or "")
        code = str(element.get("code") or "")
        if re.search(r"\.replace(?:All|First)?\b", method_full_name) or re.search(r"\.replace(?:All|First)?\s*\(", code):
            observations.append({
                "kind": "string_replacement",
                "method_full_name": method_full_name,
                "code": code,
                "line": element.get("lineNumber"),
                "status": "TRANSFORMATION_OBSERVED",
                "sanitizer_assessment": "NOT_ASSESSED",
                "effectiveness": "UNVERIFIED",
            })
    return observations


def analyze_rule_flows(
    rule,
    source_matches,
    sink_matches,
    node_to_methods,
    joern_flows,
    calls,
    argument_mappings=None
):

    pair_results = []
    confirmed_flows = []
    calls_by_id = {str(call["call_id"]): call for call in calls}

    for source in source_matches:

        for sink in sink_matches:

            global_paths = joern_flows.get((
                str(source["call_id"]),
                str(sink["argument_node_id"])
            ), [])

            if global_paths:
                for path_elements in global_paths:
                    sanitizer_observations = sanitizer_matches(
                        rule,
                        path_elements
                    )
                    flow_status = (
                        "FLOW_FOUND_SANITIZER_PRESENT_REVIEW"
                        if sanitizer_observations
                        else "FLOW_FOUND"
                    )
                    method_names = list(dict.fromkeys(
                        element.get("methodFullName", "")
                        for element in path_elements
                        if element.get("methodFullName")
                    ))
                    flow = {
                        "rule_id": rule["id"],
                        "cwe": rule.get("cwe"),
                        "rule_name": rule.get("name"),
                        "method": " -> ".join(method_names),
                        "source": source,
                        "sink": sink,
                        "flow_status": flow_status,
                        "analysis_scope": "repository_interprocedural",
                        "flow_engine": "Joern reachableByFlows",
                        "flow_confirmed": True,
                        "path": joern_path_nodes(path_elements),
                        "edges": [],
                        "sanitizer_matches": sanitizer_observations,
                        "transformations": transformation_observations(path_elements),
                        "argument_mapping_evidence": flow_argument_mapping_evidence(
                            path_elements, source, argument_mappings
                        ),
                    }
                    pair_results.append(flow)
                    confirmed_flows.append(flow)
                continue

            common_methods = [

                method
                for method in node_to_methods.get(
                    source["call_id"], []
                )

                if any(
                    str(node["id"]) == str(sink["argument_node_id"])
                    for node in method.get("nodes", [])
                )
            ]

            if not common_methods:

                pair_results.append({
                    "source": source,
                    "sink": sink,
                    "flow_status": (
                        "NO_INTERPROCEDURAL_FLOW_FOUND"
                        if JOERN_FLOWS_PATH.exists()
                        else "NOT_CHECKED_NO_COMMON_METHOD"
                    ),
                    "flow_confirmed": False,
                    "analysis_scope": "repository_interprocedural",
                    "flow_engine": "Joern reachableByFlows" if JOERN_FLOWS_PATH.exists() else None,
                    "path": [],
                    "interpretation": "No source-to-sink data-dependency path was confirmed for this pair."
                })

                continue

            for method in common_methods:

                path, path_edges = find_ddg_path(
                    method,
                    source["call_id"],
                    sink["argument_node_id"]
                )

                if not path:

                    pair_results.append({
                        "source": source,
                        "sink": sink,
                        "method": method["full_name"],
                        "flow_status": "NO_DDG_PATH"
                    })

                    continue

                argument_edges = verify_sink_argument(
                    method,
                    sink
                )

                flow_status = (
                    "FLOW_FOUND"
                    if argument_edges
                    else "PATH_FOUND_BUT_ARGUMENT_LINK_UNCONFIRMED"
                )

                flow = {
                    "rule_id": rule["id"],
                    "cwe": rule.get("cwe"),
                    "rule_name": rule.get("name"),

                    "method": method["full_name"],

                    "source": source,
                    "sink": sink,

                    "flow_status": flow_status,
                    "analysis_scope": "method_intra_procedural",
                    "flow_engine": "exported PDG",
                    "flow_confirmed": flow_status == "FLOW_FOUND",

                    "path": get_path_nodes(
                        method,
                        path
                    ),

                    "edges": path_edges,

                    "sink_argument_dependency": argument_edges
                }

                path_call_elements = []
                for node_id in path:
                    call = calls_by_id.get(str(node_id))
                    if call:
                        path_call_elements.append({
                            "methodFullName": call["method_full_name"],
                            "code": call["code"],
                            "lineNumber": call["line"]
                        })
                flow["sanitizer_matches"] = sanitizer_matches(
                    rule,
                    path_call_elements
                )
                flow["transformations"] = transformation_observations([
                    {"methodFullName": element.get("methodFullName"),
                     "code": element.get("code"), "lineNumber": element.get("lineNumber")}
                    for element in path_call_elements
                ])
                if flow["sanitizer_matches"]:
                    flow["flow_status"] = "FLOW_FOUND_SANITIZER_PRESENT_REVIEW"

                pair_results.append(flow)

                if flow_status == "FLOW_FOUND":
                    confirmed_flows.append(flow)

    return pair_results, confirmed_flows


# ==========================================
# 13. Main Analysis
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="Analyze Joern output using the configured Java source/sink registry."
    )
    parser.add_argument(
        "--run-dir",
        default=str(BASE_DIR / "outputs"),
        help="Directory containing generic_data_flow.json and pdg/ Joern outputs."
    )
    args = parser.parse_args()
    configure_run_dir(args.run_dir)

    print("=" * 60)
    print("Registry-Driven Source-to-Sink Analysis")
    print("=" * 60)

    registry = load_json(REGISTRY_PATH)
    graph = load_json(GRAPH_PATH)
    calls = load_calls()
    joern_flows = load_joern_flows()

    print(f"Registry: {registry.get('rule_set')}")
    print(f"Calls: {len(calls)}")
    print(f"Methods: {len(graph.get('methods', []))}")
    print(f"Joern whole-program paths: {sum(len(paths) for paths in joern_flows.values())}")

    parameters = load_parameters()
    argument_mappings = load_argument_mappings()
    all_sources = match_sources(
        registry,
        calls,
        parameters
    )

    node_to_methods = index_methods(graph)

    rule_results = []
    all_confirmed_flows = []

    for rule in registry.get("rules", []):

        rule_sources = []

        for source_ref in rule.get("source_refs", []):

            rule_sources.extend(
                all_sources.get(source_ref, [])
            )

        rule_sinks = match_sinks(
            rule,
            calls
        )

        pair_results, confirmed_flows = analyze_rule_flows(
            rule,
            rule_sources,
            rule_sinks,
            node_to_methods,
            joern_flows,
            calls,
            argument_mappings
        )

        all_confirmed_flows.extend(
            confirmed_flows
        )

        rule_results.append({

            "rule_id": rule["id"],
            "cwe": rule.get("cwe"),
            "name": rule.get("name"),

            "source_count": len(rule_sources),
            "sink_count": len(rule_sinks),

            "source_matches": rule_sources,
            "sink_matches": rule_sinks,

            "source_sink_pairs": pair_results,

            "confirmed_flow_count": len(
                confirmed_flows
            )
        })

    # ======================================
    # 14. Final Report
    # ======================================

    result = {

        "registry_version": registry.get("version"),
        "rule_set": registry.get("rule_set"),

        "analysis": "registry_driven_source_to_sink_analysis",

        "graph_type": "PDG",
        "dependence_type": "DDG",

        "scope": "inter_procedural_with_intra_procedural_fallback",

        "total_calls": len(calls),
        "total_methods": len(graph.get("methods", [])),
        "total_rules": len(registry.get("rules", [])),

        "total_confirmed_candidate_flows": len(
            all_confirmed_flows
        ),

        "confirmed_candidate_flows": all_confirmed_flows,

        "rules": rule_results,

        "limitations": [
            "Call-result sources and registry-selected annotated method parameters are supported.",
            "Only call-argument sinks are currently supported.",
            "Sanitizer API calls found on a path are flagged for review; description-only sanitizers and structural checks are not modeled.",
            "Inter-procedural paths are obtained from Joern reachableByFlows; the legacy PDG path finder is an intra-procedural fallback.",
            "A confirmed data-flow path establishes value propagation only; it is not by itself a vulnerability verdict.",
            "String transformations such as replace are recorded as transformations; they are not treated as sanitizers unless effectiveness is separately verified."
        ]
    }

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        OUTPUT_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False
        )

    # ======================================
    # 15. Print Summary
    # ======================================

    print("\n========== FINAL RESULTS ==========")

    print(f"Total Rules: {result['total_rules']}")

    print(
        "Confirmed Candidate Flows:",
        result["total_confirmed_candidate_flows"]
    )

    for rule in rule_results:

        print("\n------------------------------")

        print(f"Rule: {rule['rule_id']}")
        print(f"CWE: {rule['cwe']}")

        print(f"Sources: {rule['source_count']}")
        print(f"Sinks: {rule['sink_count']}")

        print(
            "Candidate Flows:",
            rule["confirmed_flow_count"]
        )

        for pair in rule["source_sink_pairs"]:

            print(
                "  ",
                pair["flow_status"],
                "| Source line:",
                pair["source"]["line"],
                "| Sink line:",
                pair["sink"]["line"]
            )

    print("\nAnalysis completed.")
    print(f"Report saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
