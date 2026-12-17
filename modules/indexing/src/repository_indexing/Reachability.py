import json
from collections import defaultdict, deque


SPRING_ENDPOINT_ANNOTATIONS = {
    "RequestMapping", "GetMapping", "PostMapping", "PutMapping",
    "DeleteMapping", "PatchMapping", "MessageMapping",
}


def load_call_graph(graph_data):
    if isinstance(graph_data, dict):
        data = graph_data
    else:
        with open(graph_data, "r", encoding="utf-8") as file:
            data = json.load(file)

    nodes = {node["id"]: node for node in data["nodes"]}
    internal_nodes = {
        node_id for node_id, node in nodes.items()
        if node.get("kind") == "internal"
    }
    graph = defaultdict(list)
    for edge in data["edges"]:
        source, target = edge["source"], edge["target"]
        if source in internal_nodes and target in internal_nodes:
            graph[source].append(target)
    return graph, nodes, internal_nodes


def _annotation_short_name(annotation):
    return str(annotation).rsplit(".", 1)[-1].split("(", 1)[0].lstrip("@")


def _spring_endpoint_annotations(node):
    annotations = {
        _annotation_short_name(annotation)
        for annotation in node.get("annotations", [])
    }
    return sorted(annotations & SPRING_ENDPOINT_ANNOTATIONS)


def _entry_point_evidence(node):
    endpoint_annotations = _spring_endpoint_annotations(node)
    if endpoint_annotations:
        return {
            "validation_status": "VERIFIED",
            "kind": "spring_endpoint",
            "evidence": "Spring endpoint method annotation",
            "annotations": endpoint_annotations,
        }
    if node.get("name") == "main":
        return {
            "validation_status": "VERIFIED",
            "kind": "main_method",
            "evidence": "Java main method name",
            "annotations": [],
        }
    return {
        "validation_status": "UNVERIFIED",
        "kind": "selected_method",
        "evidence": "Method was supplied as an entry point but has no recognized main/Spring endpoint marker",
        "annotations": [],
    }


def detect_entry_points(nodes, entry_point_ids=None):
    if entry_point_ids is not None:
        return [
            entry for entry in entry_point_ids
            if entry in nodes and nodes[entry].get("kind") == "internal"
        ]
    return [
        node_id for node_id, node in nodes.items()
        if node.get("kind") == "internal"
        and (node.get("name") == "main" or _spring_endpoint_annotations(node))
    ]


def find_path(graph, start, target):
    queue = deque([[start]])
    visited = {start}
    while queue:
        path = queue.popleft()
        current = path[-1]
        if current == target:
            return path
        for neighbor in graph[current]:
            if neighbor not in visited:
                visited.add(neighbor)
                queue.append(path + [neighbor])
    return None


def analyze_reachability(graph, nodes, entry_points, vulnerable_methods):
    results = []
    for vulnerable in vulnerable_methods:
        if vulnerable not in nodes:
            results.append({"vulnerable_method": vulnerable, "status": "METHOD_NOT_FOUND", "paths": [], "path_details": []})
            continue
        if nodes[vulnerable].get("kind") != "internal":
            results.append({"vulnerable_method": vulnerable, "status": "EXTERNAL_METHOD", "paths": [], "path_details": []})
            continue

        paths = []
        path_details = []
        verified_path_count = 0
        for entry in entry_points:
            path = find_path(graph, entry, vulnerable)
            if not path:
                continue
            evidence = _entry_point_evidence(nodes[entry])
            paths.append(path)
            path_details.append({
                "entry_point_id": entry,
                "entry_point_name": nodes[entry].get("name"),
                **evidence,
                "path": path,
            })
            if evidence["validation_status"] == "VERIFIED":
                verified_path_count += 1

        if verified_path_count:
            status = "REACHABLE"
        elif path_details:
            status = "PATH_FROM_UNVERIFIED_ENTRY_POINT"
        else:
            status = "NOT_FOUND_IN_EXTRACTED_GRAPH"
        results.append({
            "vulnerable_method": vulnerable,
            "status": status,
            "paths": paths,
            "path_details": path_details,
            "verified_path_count": verified_path_count,
        })
    return results


def run_reachability(graph_data, vulnerable_method_ids, entry_point_ids=None):
    graph, nodes, _ = load_call_graph(graph_data)
    entry_points = detect_entry_points(nodes, entry_point_ids)
    entry_point_details = []
    for entry in entry_points:
        entry_node = nodes[entry]
        entry_point_details.append({
            "id": entry,
            "name": entry_node.get("name"),
            **_entry_point_evidence(entry_node),
        })

    if not entry_points:
        return {
            "entry_points": [],
            "entry_point_details": [],
            "status": "NO_VERIFIED_ENTRY_POINTS",
            "results": [
                {"vulnerable_method": method_id, "status": "NO_VERIFIED_ENTRY_POINTS", "paths": [], "path_details": []}
                for method_id in vulnerable_method_ids
            ],
            "interpretation": "No recognized main method or Spring endpoint was available as a verified entry point.",
        }

    results = analyze_reachability(graph, nodes, entry_points, vulnerable_method_ids)
    return {
        "entry_points": entry_points,
        "entry_point_details": entry_point_details,
        "interpretation": "REACHABLE is reported only when a path starts at a recognized main method or Spring endpoint annotation.",
        "results": results,
    }
