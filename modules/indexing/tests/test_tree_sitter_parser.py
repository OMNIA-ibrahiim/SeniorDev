from repository_indexing.tree_sitter_parser import parse_java_file


def test_extracts_methods_and_nested_loop_call_metadata(tmp_path):
    source_file = tmp_path / "Calculator.java"
    source_file.write_text(
        """\
package com.example;

public class Calculator {
    public void process(int n) {
        for (int i = 0; i < n; i++) {
            save(i);
            while (n > 0) {
                save(n);
                n--;
            }
        }
    }

    private void save(int value) {
        System.out.println(value);
    }
}
""",
        encoding="utf-8",
    )

    result = parse_java_file(str(source_file))

    assert result["has_syntax_errors"] is False
    assert result["package"] == "com.example"
    assert [item["name"] for item in result["classes"]] == ["Calculator"]

    methods = {method["name"]: method for method in result["methods"]}
    assert set(methods) == {"process", "save"}
    assert [loop["nesting_depth"] for loop in methods["process"]["loops"]] == [1, 2]
    assert any(
        call["name"] == "save" and call["loop_depth_at_call"] == 1
        for call in methods["process"]["method_calls"]
    )
    assert any(
        call["name"] == "save" and call["loop_depth_at_call"] == 2
        for call in methods["process"]["method_calls"]
    )
