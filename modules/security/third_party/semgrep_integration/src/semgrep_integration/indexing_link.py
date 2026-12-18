"""Connect Semgrep findings to the Repository Indexing output.

Fills two fields on every finding:
  function_id       the changed function (from indexing['changed_functions'][].head) that contains the finding
  in_changed_range  True if the finding's lines overlap a changed range of that file in the PR
If no indexing output is given these stay null (unknown), never guessed.
"""


def _overlaps(a_start, a_end, b_start, b_end):
    return a_start <= b_end and b_start <= a_end


def enrich_with_indexing(output, indexing):
    ranges_by_file = {f["path"]: f.get("changed_ranges", []) for f in indexing.get("changed_files", [])}
    functions = [f for f in indexing.get("changed_functions", []) if f.get("head")]

    for finding in output["findings"]:
        loc = finding["location"]
        ranges = ranges_by_file.get(loc["file"], [])
        finding["in_changed_range"] = any(_overlaps(loc["start_line"], loc["end_line"], s, e) for s, e in ranges)

        inside = [f for f in functions
                  if f["head"]["file"] == loc["file"]
                  and f["head"]["start_line"] <= loc["start_line"] <= f["head"]["end_line"]]
        # smallest enclosing function wins (a lambda inside a method)
        inside.sort(key=lambda f: f["head"]["end_line"] - f["head"]["start_line"])
        finding["function_id"] = inside[0]["function_id"] if inside else None
    return output
