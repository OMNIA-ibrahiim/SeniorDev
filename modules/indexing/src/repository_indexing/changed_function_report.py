from __future__ import annotations

import copy
import json
import re
from dataclasses import asdict


def _edge_evidence(edge, nodes):
    caller_id = edge.get("caller", edge.get("source"))
    callee_id = edge.get("callee", edge.get("target"))
    caller = nodes.get(caller_id, {})
    callee = nodes.get(callee_id, {})
    return {
        "caller": {"id": caller_id, "name": caller.get("name"), "kind": caller.get("kind", "unknown")},
        "callee": {"id": callee_id, "name": callee.get("name"), "kind": edge.get("callee_kind", edge.get("kind", callee.get("kind", "unknown")))},
        "call": edge.get("code"),
        "call_name": edge.get("call_name"),
        "callsite": {
            "call_id": edge.get("call_id", edge.get("callsite", {}).get("call_id")),
            "file": edge.get("file", edge.get("callsite", {}).get("file")),
            "line": edge.get("line", edge.get("callsite", {}).get("line")),
        },
        "evidence": edge.get("evidence", "Joern CPG call node"),
    }


def _normalize_argument(value):
    return re.sub(r"\s+", "", str(value or ""))


def _masked_java_expression(expression):
    expression = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", " ", expression)
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', " ", expression)


def _line_at(source, start_line, offset):
    return start_line + source[:offset].count("\n")


def _dedupe(records):
    unique = {}
    for record in records:
        key = (
            str(record.get("call_id", record.get("parameter_id", ""))),
            record.get("method_full_name", ""),
            record.get("source_kind", record.get("name", "")),
        )
        unique[key] = record
    return list(unique.values())


def _location_record(record):
    item = copy.deepcopy(record)
    filename = item.get("filename") or item.get("file")
    if filename:
        item["file"] = str(filename).replace("\\", "/")
    return item


def _enrich_flow_evidence(flow, nodes, source_file, sink_file, sink_parameter_names):
    evidence = copy.deepcopy(flow)
    active_file = source_file or sink_file
    for item in evidence.get("path", []):
        code = str(item.get("code") or "")
        if item.get("type") == "METHOD_PARAMETER_IN" and any(
            re.search(rf"\b{re.escape(name)}\b", code)
            for name in sink_parameter_names
        ):
            active_file = sink_file or active_file
        item["file"] = (item.get("file") or active_file or "").replace("\\", "/")
        method_id = item.get("method_full_name")
        if method_id in nodes:
            method_node = nodes[method_id]
            item["method_full_name"] = method_id
            item["method_kind"] = method_node.get("kind", "unknown")
            if method_node.get("kind") == "internal":
                active_file = method_node.get("file", item["file"])
                item["file"] = active_file
            else:
                item["file"] = active_file or item["file"]
        elif item.get("line") is not None:
            candidates = [
                node for node in nodes.values()
                if node.get("kind") == "internal"
                and node.get("file") == item["file"]
                and 0 <= node.get("line", -1) <= item["line"]
            ]
            if candidates:
                nearest = max(candidates, key=lambda node: node.get("line", -1))
                item["method_full_name"] = nearest["id"]
                item["method_kind"] = "internal"
                active_file = nearest.get("file", item["file"])
                item["file"] = active_file
    for item in (evidence.get("source"), evidence.get("sink")):
        if isinstance(item, dict) and item.get("filename"):
            item["file"] = item["filename"].replace("\\", "/")
    return evidence


def _inspect_prepared_statement(source, method_start_line, sinks):
    evidence = []
    for sink in sinks:
        if sink.get("name") != "prepareStatement":
            continue
        argument = str(sink.get("argument_code", "")).strip()
        query_assignment = None
        if re.fullmatch(r"[A-Za-z_$][\w$]*", argument):
            pattern = re.compile(rf"\b(?:String\s+)?{re.escape(argument)}\s*=\s*(.*?);", re.DOTALL)
            query_assignment = pattern.search(source)
        query_expression = query_assignment.group(1).strip() if query_assignment else argument
        masked = _masked_java_expression(query_expression)
        concatenated = bool(re.search(r"\+", masked))
        literals = re.findall(r'"((?:\\.|[^"\\])*)"', query_expression)
        placeholder_count = sum(literal.count("?") for literal in literals)
        operands = list(dict.fromkeys(re.findall(r"[A-Za-z_$][\w$]*", masked)))

        prepared_statement_name = None
        assignment_pattern = re.compile(
            rf"\bPreparedStatement\s+(\w+)\s*=\s*[^;]*?\.prepareStatement\s*\(\s*{re.escape(argument)}\s*\)"
        )
        prepared_assignment = assignment_pattern.search(source)
        if prepared_assignment:
            prepared_statement_name = prepared_assignment.group(1)

        bindings = []
        if prepared_statement_name:
            binding_pattern = re.compile(
                rf"\b{re.escape(prepared_statement_name)}\.set(\w+)\s*\(\s*(\d+)\s*,"
            )
            for match in binding_pattern.finditer(source):
                bindings.append({
                    "method": "set" + match.group(1),
                    "index": int(match.group(2)),
                    "file_line": _line_at(source, method_start_line, match.start()),
                })
        bound_indexes = sorted({binding["index"] for binding in bindings})
        all_placeholders_bound = (
            placeholder_count > 0
            and set(bound_indexes) >= set(range(1, placeholder_count + 1))
        )
        parameterized = not concatenated and all_placeholders_bound
        placeholder_status = (
            "NO_PLACEHOLDERS" if placeholder_count == 0
            else "ALL_PLACEHOLDERS_BOUND" if all_placeholders_bound
            else "PLACEHOLDERS_MISSING_BINDINGS"
        )

        if concatenated:
            status = "DYNAMIC_CONCATENATION_TO_PREPARED_STATEMENT"
            interpretation = (
                "The SQL expression concatenates values before prepareStatement is called; "
                "the API name alone does not make the query parameterized."
            )
        elif all_placeholders_bound:
            status = "PLACEHOLDERS_BOUND"
            interpretation = "The query contains placeholders and matching setter calls were found on the same PreparedStatement variable."
        else:
            status = "PARAMETER_BINDING_NOT_CONFIRMED"
            interpretation = "The report could not verify a complete placeholder-to-setter mapping."

        assignment_line = (
            _line_at(source, method_start_line, query_assignment.start())
            if query_assignment else None
        )
        evidence.append({
            "status": status,
            "sink": {
                "call": sink.get("call_code"),
                "file": sink.get("filename"),
                "line": sink.get("line"),
                "argument": argument,
            },
            "query_expression": query_expression,
            "query_assignment": {
                "file_line": assignment_line,
                "expression": query_expression,
                "dynamic_concatenation": concatenated,
                "dynamic_operands": operands,
            } if query_assignment else None,
            "parameterized": parameterized,
            "placeholder_count": placeholder_count,
            "placeholder_status": placeholder_status,
            "bindings": bindings,
            "all_placeholders_bound": all_placeholders_bound,
            "interpretation": interpretation,
            "evidence_kind": "source-structure inspection; not a taint-flow claim",
        })
    return evidence


def _compact_report_payload(payload):
    """Remove duplicate source/sink and call-edge payloads while retaining evidence references."""
    compact_methods = []
    for method in payload.get("changed_functions", []):
        analysis = method.get("analysis", {})
        graph = analysis.get("call_graph", {})
        flow_data = analysis.get("data_flow", {})
        unique_edges = {}

        def add_edge(edge, relation):
            callsite = edge.get("callsite", {})
            call_id = callsite.get("call_id")
            key = str(call_id) if call_id is not None else "|".join(str(part) for part in (
                edge.get("caller", {}).get("id"), edge.get("callee", {}).get("id"),
                callsite.get("file"), callsite.get("line"), edge.get("call")
            ))
            record = unique_edges.setdefault(key, {
                "id": call_id,
                "caller": edge.get("caller", {}).get("id"),
                "caller_kind": edge.get("caller", {}).get("kind"),
                "callee": edge.get("callee", {}).get("id"),
                "callee_kind": edge.get("callee", {}).get("kind"),
                "file": callsite.get("file"),
                "line": callsite.get("line"),
                "call": edge.get("call"),
                "evidence": edge.get("evidence", "Joern CPG call node"),
                "relations": [],
            })
            if relation not in record["relations"]:
                record["relations"].append(relation)
            return key

        changed_ids = set()
        for edge in graph.get("incoming_calls", []):
            changed_ids.add(edge.get("callee", {}).get("id"))
        for edge in graph.get("outgoing_calls", []):
            changed_ids.add(edge.get("caller", {}).get("id"))

        path_records = []
        for path in graph.get("reachability", {}).get("paths", []):
            path_edge_ids = []
            for edge in path.get("call_edges", []):
                path_edge_ids.append(add_edge(edge, "reachability_path"))
            path_records.append({
                "entry_point": path.get("entry_point", {}),
                "methods": [node.get("id") for node in path.get("methods", [])],
                "method_names": [node.get("name") for node in path.get("methods", [])],
                "call_edge_ids": path_edge_ids,
            })

        incoming_edge_ids = []
        for edge in graph.get("incoming_calls", []):
            incoming_edge_ids.append(add_edge(edge, "incoming_to_changed_method"))
        outgoing_edge_ids = []
        for edge in graph.get("outgoing_calls", []):
            outgoing_edge_ids.append(add_edge(edge, "outgoing_from_changed_method"))

        def compact_source(source):
            return {
                "id": source.get("call_id"),
                "kind": source.get("source_kind", "call_result"),
                "name": source.get("name"),
                "method": source.get("method_full_name"),
                "file": source.get("file", source.get("filename")),
                "line": source.get("line"),
                "annotations": source.get("annotations", []),
                "code": source.get("code"),
            }

        def compact_sink(sink):
            return {
                "id": sink.get("call_id"),
                "name": sink.get("name"),
                "api": sink.get("method_full_name"),
                "caller": sink.get("caller_method_full_name"),
                "file": sink.get("file", sink.get("filename")),
                "line": sink.get("line"),
                "call": sink.get("call_code"),
                "argument": sink.get("argument_code"),
                "role": sink.get("role"),
            }

        sources_by_id = {}
        for source in flow_data.get("sources", []):
            compact = compact_source(source)
            sources_by_id[str(compact.get("id"))] = compact
        sinks_by_id = {}
        for sink in flow_data.get("sinks", []):
            compact = compact_sink(sink)
            sinks_by_id[str(compact.get("id"))] = compact

        flows = []
        for index, flow in enumerate(flow_data.get("confirmed_flows", []), start=1):
            transition_ids = []
            for transition in flow.get("interprocedural_call_transitions", []):
                for edge in transition.get("call_edges", []):
                    transition_ids.append(add_edge(edge, "data_flow_method_transition"))
            steps = []
            for step in flow.get("path", []):
                file = step.get("file") or "?"
                line = step.get("line") if step.get("line") is not None else "?"
                method_id = step.get("method_full_name") or "?"
                node_type = step.get("type") or "node"
                code = str(step.get("code") or "").replace("\\n", " ")
                steps.append(f"{file}:{line} | {method_id} | {node_type} | {code}")
            mapping = flow.get("argument_mapping_evidence", {})
            mapping_fields = (
                "call_id", "caller_method_full_name", "callee_method_full_name",
                "filename", "call_line", "argument_index", "argument_code",
                "parameter_id", "parameter_name", "parameter_index", "parameter_line",
            )
            transition_call_ids = {str(call_id) for call_id in transition_ids}
            relevant_mappings = [
                row for row in mapping.get("mappings_used", [])
                if str(row.get("call_id")) in transition_call_ids
            ]
            compact_mappings = [
                {
                    **{key: row.get(key) for key in mapping_fields},
                    "filename": str(row.get("filename") or "").replace("\\", "/"),
                }
                for row in relevant_mappings
            ]
            source_name = str(flow.get("source", {}).get("name") or "")
            source_forwarding = next((row for row in compact_mappings
                if row.get("parameter_name") == source_name
                and _normalize_argument(row.get("argument_code")) == _normalize_argument(source_name)), None)
            query_to_action = next((row for row in compact_mappings
                if row.get("parameter_name") == "action"
                and _normalize_argument(row.get("argument_code")) == "query"), None)
            action_mapping_count = sum(
                row.get("parameter_name") == "action"
                and _normalize_argument(row.get("argument_code")) == "query"
                for row in compact_mappings
            )
            mapping_status = (
                "VERIFIED_BY_CPG_ARGUMENT_INDEX"
                if source_forwarding and query_to_action and action_mapping_count == 1
                else "AMBIGUOUS_CPG_ARGUMENT_MAPPING"
                if action_mapping_count > 1
                else "NOT_VERIFIED"
            )
            transformations = []
            for observation in flow.get("transformations", []):
                matching_step = next((
                    step for step in flow.get("path", [])
                    if step.get("line") == observation.get("line")
                    and step.get("code") == observation.get("code")
                ), {})
                transformations.append({
                    "kind": observation.get("kind"),
                    "call": observation.get("code"),
                    "file": matching_step.get("file"),
                    "line": observation.get("line"),
                    "status": observation.get("status"),
                    "sanitizer_assessment": observation.get("sanitizer_assessment", "NOT_ASSESSED"),
                    "effectiveness": observation.get("effectiveness", "UNVERIFIED"),
                })
            flows.append({
                "id": f"flow-{index}",
                "source_ref": flow.get("source", {}).get("call_id"),
                "sink_ref": flow.get("sink", {}).get("call_id"),
                "status": flow.get("flow_status"),
                "engine": flow.get("flow_engine"),
                "scope": flow.get("analysis_scope"),
                "call_edge_refs": list(dict.fromkeys(transition_ids)),
                "argument_mapping_check": {
                    "status": mapping_status,
                    "source_parameter": source_name,
                    "target_parameter": "action",
                    "source_parameter_forwarding": source_forwarding,
                    "query_to_action_mapping": query_to_action,
                    "mappings": compact_mappings,
                },
                "trace": steps,
                "transformations": transformations,
                "sanitizer_observations": flow.get("sanitizer_matches", []),
            })

        pair_evaluations = []
        for pair in flow_data.get("source_sink_pair_evaluations", []):
            pair_evaluations.append({
                "source_ref": pair.get("source", {}).get("call_id"),
                "sink_ref": pair.get("sink", {}).get("call_id"),
                "status": pair.get("flow_status"),
                "scope": pair.get("analysis_scope"),
                "engine": pair.get("flow_engine"),
            })

        query_evidence = []
        for evidence in analysis.get("query_construction_evidence", []):
            sink_info = evidence.get("sink", {})
            sink_ref = next((
                sink.get("call_id") for sink in flow_data.get("sinks", [])
                if sink.get("call_code") == sink_info.get("call")
                and sink.get("line") == sink_info.get("line")
            ), None)
            assignment = evidence.get("query_assignment") or {}
            query_evidence.append({
                "status": evidence.get("status"),
                "sink_ref": sink_ref,
                "sink": {
                    "call": sink_info.get("call"),
                    "file": str(sink_info.get("file") or "").replace("\\", "/"),
                    "line": sink_info.get("line"),
                    "argument": sink_info.get("argument"),
                },
                "query_assignment": {
                    "file_line": assignment.get("file_line"),
                    "expression": assignment.get("expression"),
                    "dynamic_concatenation": assignment.get("dynamic_concatenation"),
                    "dynamic_operands": assignment.get("dynamic_operands", []),
                },
                "parameterized": evidence.get("parameterized", False),
                "placeholder_count": evidence.get("placeholder_count"),
                "placeholder_status": evidence.get("placeholder_status"),
                "bindings": evidence.get("bindings", []),
                "all_placeholders_bound": evidence.get("all_placeholders_bound"),
                "interpretation": evidence.get("interpretation"),
            })

        old_lines = (method.get("old_source") or "").splitlines()
        new_lines = (method.get("new_source") or "").splitlines()
        old_start = (method.get("old_range") or {}).get("start_line", 1)
        new_start = (method.get("new_range") or {}).get("start_line", 1)
        code_changes = {
            "removed": [
                {"line": line, "code": old_lines[line - old_start]}
                for line in method.get("removed_lines", [])
                if 0 <= line - old_start < len(old_lines)
            ],
            "added": [
                {"line": line, "code": new_lines[line - new_start]}
                for line in method.get("added_lines", [])
                if 0 <= line - new_start < len(new_lines)
            ],
        }

        method_copy = {
            key: method.get(key)
            for key in (
                "file", "name", "qualified_name", "signature", "change_type",
                "old_range", "new_range"
            )
        }
        method_copy["code_changes"] = code_changes
        method_copy["analysis"] = {
            "parser": analysis.get("parser", {}),
            "call_graph": {
                "status": graph.get("status"),
                "scope": graph.get("analysis_scope"),
                "changed_method_ids": sorted(changed_ids),
                "edges": list(unique_edges.values()),
                "incoming_edge_refs": incoming_edge_ids,
                "outgoing_edge_refs": outgoing_edge_ids,
                "reachability": {
                    "status": graph.get("reachability", {}).get("status"),
                    "paths": path_records,
                    "unverified_entry_point_paths": [
                        {
                            "entry_point": path.get("entry_point", {}),
                            "methods": [node.get("id") for node in path.get("methods", [])],
                            "method_names": [node.get("name") for node in path.get("methods", [])],
                            "call_edge_ids": [
                                add_edge(edge, "unverified_entry_point_path")
                                for edge in path.get("call_edges", [])
                            ],
                        }
                        for path in graph.get("reachability", {}).get("unverified_entry_point_paths", [])
                    ],
                    "interpretation": graph.get("reachability", {}).get("interpretation"),
                },
                "limitations": graph.get("limitations", []),
            },
            "data_flow": {
                "status": flow_data.get("status"),
                "analysis_kind": flow_data.get("analysis_kind"),
                "vulnerability_verdict": flow_data.get("vulnerability_verdict"),
                "sources": list(sources_by_id.values()),
                "sinks": list(sinks_by_id.values()),
                "confirmed_flows": flows,
                "source_sink_pair_evaluations": pair_evaluations,
                "confirmed_flow_count": flow_data.get("confirmed_flow_count", len(flows)),
                "rules": flow_data.get("rules", []),
                "interpretation": flow_data.get("interpretation"),
            },
            "query_construction_evidence": query_evidence,
        }
        compact_methods.append(method_copy)

    return {
        "schema_version": payload.get("schema_version", "1.0"),
        "report_type": payload.get("report_type", "changed_functions_focused"),
        "pr": payload.get("pr", {}),
        "summary": payload.get("summary", {}),
        "changed_function_count": len(compact_methods),
        "changed_functions": compact_methods,
        "report_semantics": payload.get("report_semantics", {}),
    }


def build_changed_function_report(result, *, repo=None, number=None, title=None):
    """Return a compact report with call and data-flow evidence scoped to changed methods."""
    graph = result.call_graph or {"nodes": [], "edges": []}
    nodes = {node["id"]: node for node in graph.get("nodes", [])}
    edges = graph.get("edges", [])
    reachability = result.reachability or {}
    data_flow = result.data_flow or {}
    focused_methods = []

    for file in result.files:
        for method in file.changed_functions:
            method_data = asdict(method)
            matched_nodes = [
                node for node in graph.get("nodes", [])
                if method.id in node.get("changed_method_ids", [])
            ]
            changed_node_ids = {node["id"] for node in matched_nodes}
            direct_edges = [
                edge for edge in edges
                if edge.get("source") in changed_node_ids or edge.get("target") in changed_node_ids
            ]
            reach_results = [
                item for item in reachability.get("results", [])
                if item.get("vulnerable_method") in changed_node_ids
            ]

            path_ids = set()
            path_records = []
            unverified_path_records = []
            for reach_result in reach_results:
                path_details = reach_result.get("path_details", [])
                for path_detail in path_details:
                    path = path_detail.get("path", [])
                    path_edges = []
                    for source, target in zip(path, path[1:]):
                        matching_edge = next((
                            edge for edge in edges
                            if edge.get("source") == source and edge.get("target") == target
                        ), None)
                        if matching_edge:
                            path_edges.append(_edge_evidence(matching_edge, nodes))
                    record = {
                        "entry_point": {
                            "id": path_detail.get("entry_point_id"),
                            "name": path_detail.get("entry_point_name"),
                            "validation_status": path_detail.get("validation_status"),
                            "kind": path_detail.get("kind"),
                            "annotations": path_detail.get("annotations", []),
                            "evidence": path_detail.get("evidence"),
                        },
                        "methods": [
                            {
                                "id": node_id,
                                "name": nodes.get(node_id, {}).get("name"),
                                "kind": nodes.get(node_id, {}).get("kind", "unknown"),
                                "annotations": nodes.get(node_id, {}).get("annotations", []),
                            } for node_id in path
                        ],
                        "call_edges": path_edges,
                        "path_semantics": "call reachability only; does not assert data propagation",
                    }
                    if path_detail.get("validation_status") == "VERIFIED":
                        path_ids.update(path)
                        path_records.append(record)
                    else:
                        unverified_path_records.append(record)

            relevant_rules = []
            relevant_sinks = []
            relevant_sources = []
            relevant_confirmed_flows = []
            relevant_pairs = []
            for rule in data_flow.get("rules", []):
                sinks = [
                    sink for sink in rule.get("sink_matches", [])
                    if sink.get("caller_method_full_name") in changed_node_ids
                    or (
                        sink.get("filename", "").replace("\\", "/") == file.path.replace("\\", "/")
                        and (method_data.get("new_range") or {}).get("start_line", 0) <= sink.get("line", -1)
                        <= (method_data.get("new_range") or {}).get("end_line", -1)
                    )
                ]
                sink_ids = {str(sink.get("call_id")) for sink in sinks}
                sources = [
                    source for source in rule.get("source_matches", [])
                    if source.get("method_full_name") in path_ids
                ]
                sources = _dedupe(sources)
                sinks = _dedupe(sinks)
                sink_ids = {str(sink.get("call_id")) for sink in sinks}
                pairs = [
                    pair for pair in rule.get("source_sink_pairs", [])
                    if str(pair.get("sink", {}).get("call_id")) in sink_ids
                    and pair.get("source", {}).get("method_full_name") in path_ids
                ]
                flows = [
                    flow for flow in data_flow.get("confirmed_candidate_flows", [])
                    if flow.get("rule_id") == rule.get("rule_id")
                    and str(flow.get("sink", {}).get("call_id")) in sink_ids
                ]
                if not (sinks or flows):
                    continue
                relevant_rules.append({
                    "rule_id": rule.get("rule_id"),
                    "cwe": rule.get("cwe"),
                    "name": rule.get("name"),
                    "source_match_count_in_call_path": len(sources),
                    "sink_count_in_changed_method": len(sinks),
                    "confirmed_data_flow_count": len(flows),
                    "flow_confirmation": "CONFIRMED" if flows else "NO_CONFIRMED_FLOW",
                    "interpretation": (
                        "Sources and sinks are listed separately. Only confirmed flows contain a data-dependency trace."
                        if not flows else
                        "At least one source-to-sink data-dependency path was confirmed; review the attached path before making a vulnerability decision."
                    ),
                })
                relevant_sources.extend(_location_record(source) for source in sources)
                relevant_sinks.extend(_location_record(sink) for sink in sinks)
                sink_method_parameters = {
                    match.group(1)
                    for match in re.finditer(r"\b[A-Za-z_$][\w.$<>?\[\]]*\s+([A-Za-z_$][\w$]*)\s*(?:,|\))", method.signature)
                }
                for flow in flows:
                    flow_evidence = _enrich_flow_evidence(
                        flow,
                        nodes,
                        flow.get("source", {}).get("filename", ""),
                        flow.get("sink", {}).get("filename", ""),
                        sink_method_parameters,
                    )
                    internal_path_methods = []
                    for path_node in flow_evidence.get("path", []):
                        method_id = path_node.get("method_full_name")
                        if (path_node.get("method_kind") == "internal"
                                and method_id in nodes
                                and (not internal_path_methods or internal_path_methods[-1] != method_id)):
                            internal_path_methods.append(method_id)
                    transitions = []
                    for caller_id, callee_id in zip(internal_path_methods, internal_path_methods[1:]):
                        candidates = [
                            edge for edge in edges
                            if edge.get("source") == caller_id and edge.get("target") == callee_id
                        ]
                        transitions.append({
                            "from_method": caller_id,
                            "to_method": callee_id,
                            "resolution_status": "UNIQUE_CALLSITE" if len(candidates) == 1 else "MULTIPLE_OR_MISSING_CALLSITES",
                            "call_edges": [_edge_evidence(edge, nodes) for edge in candidates],
                            "evidence": "internal method transition in the Joern data-flow trace aligned with recorded CPG call nodes",
                        })
                    flow_evidence["interprocedural_call_transitions"] = transitions
                    relevant_confirmed_flows.append(flow_evidence)
                relevant_pairs.extend(pairs)

            call_graph_record = {
                "status": "MATCHED" if matched_nodes else "NOT_MATCHED",
                "analysis_scope": "Joern CPG direct static calls in the PR head snapshot",
                "limitations": [
                    "Only call nodes emitted by Joern are represented; unresolved/reflection-driven runtime dispatch may be absent.",
                    "Reachability paths describe calls, not data propagation.",
                ],
                "call_edge_evidence": [_edge_evidence(edge, nodes) for edge in direct_edges],
                "incoming_calls": [
                    _edge_evidence(edge, nodes) for edge in direct_edges
                    if edge.get("target") in changed_node_ids
                ],
                "outgoing_calls": [
                    _edge_evidence(edge, nodes) for edge in direct_edges
                    if edge.get("source") in changed_node_ids
                ],
                "reachability": {
                    "status": reach_results[0].get("status") if reach_results else "NOT_EVALUATED",
                    "paths": path_records,
                    "unverified_entry_point_paths": unverified_path_records,
                    "interpretation": "REACHABLE requires a recognized main/Spring endpoint as the path start; a call path alone is insufficient.",
                },
            }

            relevant_sources = _dedupe(relevant_sources)
            relevant_sinks = _dedupe(relevant_sinks)
            method_sinks = [sink for sink in relevant_sinks if sink.get("name") == "prepareStatement"]
            sql_structure = _inspect_prepared_statement(
                method.new_source or "",
                (method_data.get("new_range") or {}).get("start_line", 1),
                method_sinks,
            )
            data_flow_record = {
                "status": "ANALYZED" if result.data_flow is not None else "NOT_RUN",
                "analysis_kind": "source_to_sink_value_propagation",
                "vulnerability_verdict": "NOT_AUTO_DETERMINED",
                "sources": relevant_sources,
                "sinks": relevant_sinks,
                "confirmed_flows": relevant_confirmed_flows,
                "source_sink_pair_evaluations": relevant_pairs,
                "confirmed_flow_count": len(relevant_confirmed_flows),
                "rules": relevant_rules,
                "interpretation": (
                    "Source presence and sink presence are not treated as a flow. No vulnerability is confirmed without a data-dependency trace."
                    if not relevant_confirmed_flows else
                    "The attached data-dependency paths establish value propagation; they remain analysis evidence rather than a final exploitability verdict."
                ),
            }

            focused_methods.append({
                "file": file.path,
                "name": method.name,
                "qualified_name": method.qualified_name,
                "signature": method.signature,
                "change_type": method.change_type,
                "old_range": method_data.get("old_range"),
                "new_range": method_data.get("new_range"),
                "added_lines": method.added_lines,
                "removed_lines": method.removed_lines,
                "old_source": method.old_source,
                "new_source": method.new_source,
                "analysis": {
                    "parser": {
                        "status": "PARSED" if file.parse_error is None and file.analyzed else "PARTIAL_OR_FAILED",
                        "backend": file.analysis_backend,
                        "message": file.parse_error,
                    },
                    "call_graph": call_graph_record,
                    "data_flow": data_flow_record,
                    "query_construction_evidence": sql_structure,
                },
            })

    payload = {
        "schema_version": "1.0",
        "report_type": "changed_functions_focused",
        "pr": {
            "repo": repo or result.pr.repo,
            "number": number if number is not None else result.pr.number,
            "title": title or result.pr.title,
            "base_sha": result.pr.base_sha,
            "head_sha": result.pr.head_sha,
            "merge_base_sha": result.pr.merge_base_sha,
        },
        "summary": asdict(result.summary),
        "changed_function_count": len(focused_methods),
        "changed_functions": focused_methods,
        "report_semantics": {
            "call_graph_edges": "Each edge represents an actual Joern CPG call node and includes its caller, callee, call site, and callee kind.",
            "data_flow": "Sources, sinks, confirmed flows, and source/sink pair evaluations are separate; a flow is value-propagation evidence, not by itself a vulnerability verdict.",
            "prepared_statement": "PreparedStatement use is not considered safe unless the SQL query is non-dynamic and placeholders are matched with setter calls.",
        },
    }
    return json.dumps(_compact_report_payload(payload), indent=2, ensure_ascii=False)
