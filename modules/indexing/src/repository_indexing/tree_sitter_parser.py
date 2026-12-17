
from pathlib import Path

from .java_functions import TreeSitterJavaExtractor, _METHOD_NODES


LOOP_TYPES = {
    "for_statement",
    "enhanced_for_statement",
    "while_statement",
    "do_statement",
}

CLASS_TYPES = {
    "class_declaration",
    "interface_declaration",
    "enum_declaration",
    "record_declaration",
    "annotation_type_declaration",
}

MODIFIER_TYPES = {
    "public",
    "private",
    "protected",
    "static",
    "final",
    "abstract",
    "synchronized",
    "native",
    "strictfp",
    "default",
    "transient",
    "volatile",
}


def parse_java_file(file_path: str) -> dict:
    """Parse one Java file and extract method metadata and call sites."""

    path = Path(file_path)
    return parse_java_source(path.read_text(encoding="utf-8"), str(path))


def parse_java_source(source: str, file_path: str = "<memory>") -> dict:
    path = Path(file_path)
    source_code = source.encode("utf-8")
    extractor = TreeSitterJavaExtractor()
    tree = extractor._parser.parse(source_code)
    root = tree.root_node
    canonical = {m.start_byte: m
                 for m in extractor.extract_tree(root, source_code).methods}

    # 1. Extract package name
    package_name = ""
    package_node = next(
        (
            child
            for child in root.children
            if child.type == "package_declaration"
        ),
        None,
    )

    if package_node is not None:
        package_text = package_node.text.decode("utf-8").strip()
        package_name = (
            package_text.removeprefix("package")
            .removesuffix(";")
            .strip()
        )

    # 2. Extract imports
    imports = [
        child.text.decode("utf-8").strip()
        for child in root.children
        if child.type == "import_declaration"
    ]

    classes = []
    methods = []

    def get_text(node):
        if node is None:
            return None
        return node.text.decode("utf-8")

    # 3. Extract visibility, modifiers, and annotations
    def get_modifiers(modifiers_node):
        modifiers = []
        annotations = []
        visibility = "package-private"

        if modifiers_node is None:
            return visibility, modifiers, annotations

        for child in modifiers_node.children:
            if child.type in {"marker_annotation", "annotation"}:
                annotations.append(get_text(child))
                continue

            if child.type in MODIFIER_TYPES:
                value = get_text(child)
                modifiers.append(value)

                if value in {"public", "private", "protected"}:
                    visibility = value

        return visibility, modifiers, annotations

    # 4. Extract class information
    def get_class_info(class_node):
        name_node = class_node.child_by_field_name("name")
        class_name = get_text(name_node) or "<anonymous>"

        qualified_name = (
            f"{package_name}.{class_name}"
            if package_name
            else class_name
        )

        extends_node = class_node.child_by_field_name("superclass")
        implements_node = class_node.child_by_field_name("interfaces")

        extends_value = get_text(extends_node)
        if extends_value:
            extends_value = (
                extends_value.removeprefix("extends").strip()
            )

        implements = []
        if implements_node is not None:
            type_list = next((child for child in implements_node.named_children
                              if child.type == "type_list"), implements_node)
            implements = [get_text(child) for child in type_list.named_children]

        modifiers_node = next(
            (
                child
                for child in class_node.children
                if child.type == "modifiers"
            ),
            None,
        )

        _, _, class_annotations = get_modifiers(modifiers_node)

        return {
            "name": class_name,
            "qualified_name": qualified_name,
            "extends": extends_value,
            "implements": implements,
            "annotations": class_annotations,
            "start_line": class_node.start_point.row + 1,
            "end_line": class_node.end_point.row + 1,
        }

    # 5. Convert Java parameters to the schema's params format
    def get_parameters(params_node):
        params = []

        if params_node is None:
            return params

        for child in params_node.named_children:
            if child.type in {
                "formal_parameter",
                "spread_parameter",
                "receiver_parameter",
            }:
                name_node = child.child_by_field_name("name")
                type_node = child.child_by_field_name("type")

                params.append({
                    "type": get_text(type_node),
                    "name": get_text(name_node),
                })

        return params

    # 6. Build class information, including nested classes
    def get_class_chain(class_chain):
        if not class_chain:
            return None

        names = [item["name"] for item in class_chain]

        qualified_name = (
            ".".join([package_name] + names)
            if package_name
            else ".".join(names)
        )

        current_class = class_chain[-1]

        return {
            "qualified_name": qualified_name,
            "extends": current_class["extends"],
            "implements": current_class["implements"],
            "annotations": current_class["annotations"],
        }

    # 7. Walk the syntax tree and extract methods
    def walk(node, class_chain=None):
        if class_chain is None:
            class_chain = []

        if node.type in CLASS_TYPES:
            class_info = get_class_info(node)
            class_info["qualified_name"] = ".".join(
                [part for part in [package_name, *[c["name"] for c in class_chain], class_info["name"]] if part]
            )
            classes.append(class_info)
            class_chain = class_chain + [class_info]

        if node.type in _METHOD_NODES:
            name_node = node.child_by_field_name("name")
            params_node = node.child_by_field_name("parameters")
            return_node = node.child_by_field_name("type")

            modifiers_node = next(
                (
                    child
                    for child in node.children
                    if child.type == "modifiers"
                ),
                None,
            )

            visibility, modifiers, annotations = get_modifiers(
                modifiers_node
            )

            method_name = get_text(name_node) or "<unknown>"
            params = get_parameters(params_node)
            class_info = get_class_chain(class_chain)

            class_qualified_name = (
                class_info["qualified_name"]
                if class_info
                else "<unknown>"
            )

            # Build a source-based method ID.
            # Type names are not fully resolved yet.
            param_types = [
                param["type"] or "?"
                for param in params
            ]

            method_id = (
                f"{class_qualified_name}.{method_name}"
                f"({', '.join(param_types)})"
            )

            signature_params = ", ".join(
                f"{param['type'] or '?'} {param['name'] or '?'}"
                for param in params
            )

            signature = f"{method_name}({signature_params})"

            # 8. Extract method calls and their loop depth
            method_calls = []

            def find_calls(subnode, loop_depth=0):
                if subnode != node and (subnode.type in _METHOD_NODES | CLASS_TYPES
                                        or subnode.type in {"class_body", "lambda_expression"}):
                    return
                current_depth = loop_depth

                if subnode.type in LOOP_TYPES:
                    current_depth += 1

                if subnode.type == "method_invocation":
                    call_name_node = subnode.child_by_field_name("name")

                    if call_name_node is not None:
                        method_calls.append({
                            "name": get_text(call_name_node),
                            "start_line": subnode.start_point.row + 1,
                            "end_line": subnode.end_point.row + 1,
                            "loop_depth_at_call": current_depth,
                        })

                for child in subnode.children:
                    find_calls(child, current_depth)

            find_calls(node)

            # 9. Extract loops and their nesting depth
            loops = []

            def find_loops(subnode, loop_depth=0):
                if subnode != node and (subnode.type in _METHOD_NODES | CLASS_TYPES
                                        or subnode.type in {"class_body", "lambda_expression"}):
                    return
                current_depth = loop_depth

                if subnode.type in LOOP_TYPES:
                    current_depth += 1

                    loops.append({
                        "type": subnode.type,
                        "start_line": subnode.start_point.row + 1,
                        "end_line": subnode.end_point.row + 1,
                        "nesting_depth": current_depth,
                    })

                for child in subnode.children:
                    find_loops(child, current_depth)

            find_loops(node)

            # 10. Save the method information
            methods.append({
                "id": method_id,
                "name": method_name,
                "qualified_name": (
                    f"{class_qualified_name}.{method_name}"
                ),
                "class_name": (
                    class_chain[-1]["name"]
                    if class_chain
                    else None
                ),
                "signature": signature,
                "kind": "method",
                "visibility": visibility,
                "modifiers": modifiers,
                "annotations": annotations,
                "params": params,
                "class": class_info,
                "file": str(path),
                "source": get_text(node),

                # Present in the prototype, but absent from the
                # supplied final-schema example: confirm with the team.
                "return_type": get_text(return_node),

                # Useful for testing; final schema does not list these
                # as method fields in section 9.1.
                "start_line": node.start_point.row + 1,
                "end_line": node.end_point.row + 1,
                "method_calls": method_calls,
                "loops": loops,

                # The Diff Parser must determine this by matching
                # methods against the PR's changed_functions.
                "changed": None,
            })
            method = canonical.get(node.start_byte)
            if method is not None:
                record = methods[-1]
                record.update(id=method.key, qualified_name=method.qualified_name,
                              class_name=method.class_name, signature=method.signature,
                              kind="constructor" if node.type != "method_declaration" else "method",
                              loops=list(method.loops), method_calls=list(method.method_calls),
                              conditions=list(method.conditions))
                if record["class"] is not None:
                    record["class"]["qualified_name"] = method.qualified_name.rsplit(".", 1)[0]
                record["params"] = [
                    {"type": ptype, "name": name}
                    for ptype, name in zip(method.param_types, method.param_names)
                ]

        for child in node.children:
            walk(child, class_chain)

    walk(root)

    return {
        "file": str(path),
        "package": package_name or None,
        "imports": imports,
        "has_syntax_errors": root.has_error,
        "classes": classes,
        "methods": methods,
    }
