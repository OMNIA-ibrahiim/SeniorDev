from repository_indexing.parser import DiffParser
from difflib import unified_diff


old_source = """
class Example {
    void process(int n) {
        int total = 0;
        total++;
    }
}
"""

new_source = """
class Example {
    void process(int n) {
        int total = 0;
        for (int i = 0; i < n; i++) {
            save(i);
        }
        total++;
    }

    void save(int value) {
        System.out.println(value);
    }
}
"""

diff_text = "diff --git a/Example.java b/Example.java\n" + "".join(
    unified_diff(old_source.splitlines(True), new_source.splitlines(True),
                 fromfile="a/Example.java", tofile="b/Example.java")
)


def test_changed_function_includes_loop_and_call_metadata():
    result = DiffParser().parse(
        diff_text,
        lambda path: old_source,
        lambda path: new_source,
    )
    functions = {
        function.name: function
        for file in result.files
        for function in file.changed_functions
    }

    process = functions["process"]
    assert process.loops
    assert any(call["name"] == "save" for call in process.method_calls)


def test_new_function_is_included_in_result():
    result = DiffParser().parse(
        diff_text,
        lambda path: old_source,
        lambda path: new_source,
    )
    functions = {
        function.name: function
        for file in result.files
        for function in file.changed_functions
    }

    assert functions["save"].change_type == "added"
