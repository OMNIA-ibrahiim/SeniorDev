import json
import sys
from pathlib import Path

import pytest
from jsonschema import validate

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))
from semgrep_integration.cwe_map import extract_cwe_ids, map_finding  # noqa: E402
from semgrep_integration.normalize import normalize, failed_output  # noqa: E402
from semgrep_integration import enrich_with_indexing  # noqa: E402

SCHEMA = json.loads((ROOT / "schemas" / "semgrep_output.schema.json").read_text(encoding="utf-8"))
FIX = ROOT / "tests" / "fixtures"


def load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


# ---------- cwe_map ----------
def test_extract_cwe_plain_string():
    assert extract_cwe_ids("CWE-89") == [89]


def test_extract_cwe_registry_list():
    assert extract_cwe_ids(["CWE-89: Improper Neutralization of ... ('SQL Injection')"]) == [89]


def test_extract_cwe_missing_or_garbage():
    assert extract_cwe_ids(None) == []
    assert extract_cwe_ids("not a cwe") == []


def test_map_in_scope_out_of_scope_and_unmapped():
    assert map_finding({"cwe": "CWE-79"}, "x")[0] == "xss"
    vtype, cwe = map_finding({"cwe": ["CWE-502: Deserialization"]}, "x")
    assert vtype == "other" and cwe["id"] == "CWE-502" and cwe["in_scope"] is False
    vtype, cwe = map_finding({}, "some-random-rule")
    assert vtype == "other" and cwe["mapping_source"] == "unmapped" and cwe["id"] is None


def test_map_rule_id_fallback_when_no_cwe():
    vtype, cwe = map_finding({}, "java.lang.security.audit.sqli.jdbc-sqli")
    assert vtype == "sql_injection" and cwe["mapping_source"] == "custom_map"


# ---------- normalize ----------
def test_custom_rules_output_is_valid_and_complete(tmp_path):
    out = normalize(load("raw_custom_rules.json"), ROOT, "pr-1", [], ["rules/seniordev_java.yaml"])
    validate(out, SCHEMA)
    assert out["status"] == "scanned"
    assert {f["cwe"]["id"] for f in out["findings"]} == {"CWE-22", "CWE-78", "CWE-79", "CWE-89"}
    assert all(f["rule_source"] == "custom" and f["rule_id"].startswith("seniordev-") for f in out["findings"])


def test_snippet_is_read_from_file_not_requires_login():
    out = normalize(load("raw_custom_rules.json"), ROOT, "pr-1", [], [])
    assert all(f["snippet"] and f["snippet"] != "requires login" for f in out["findings"])


def test_duplicates_on_same_line_are_merged(tmp_path):
    out = normalize(load("raw_old_and_registry.json"), tmp_path, "pr-1", ["p/java"], [])
    validate(out, SCHEMA)
    sqli_line15 = [f for f in out["findings"]
                   if f["location"]["start_line"] == 15 and f["vulnerability_type"] == "sql_injection"]
    assert len(sqli_line15) == 1                       # formatted-sql-string + jdbc-sqli became one
    assert sqli_line15[0]["also_matched_by"]           # the other rule is still listed
    assert out["summary"]["duplicates_merged"] >= 1


def test_failed_output_is_schema_valid():
    validate(failed_output("pr-1", "semgrep_failed", "boom"), SCHEMA)


def test_scanner_errors_make_status_partial():
    raw = load("raw_custom_rules.json")
    raw["errors"] = [{"path": "samples/Broken.java", "message": "Syntax error"}]
    out = normalize(raw, ROOT, "pr-1", [], [])
    assert out["status"] == "partial" and out["errors"][0]["file"] == "samples/Broken.java"
    validate(out, SCHEMA)


# ---------- indexing link ----------
def test_enrich_with_indexing():
    out = normalize(load("raw_custom_rules.json"), ROOT, "pr-1", [], [])
    f0 = out["findings"][0]
    file, line = f0["location"]["file"], f0["location"]["start_line"]
    indexing = {
        "changed_files": [{"path": file, "changed_ranges": [[line - 1, line + 1]]}],
        "changed_functions": [{"function_id": "A.m(String)", "head": {"file": file, "start_line": line - 3, "end_line": line + 2}}],
    }
    enrich_with_indexing(out, indexing)
    assert f0["function_id"] == "A.m(String)" and f0["in_changed_range"] is True
    assert all(f["in_changed_range"] is False for f in out["findings"][1:])
    validate(out, SCHEMA)


# ---------- config ----------
def test_default_config_uses_custom_and_community(tmp_path):
    from semgrep_integration.config import resolve_configs
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "seniordev_java.yaml").write_text("rules: []")
    (tmp_path / "semgrep-community-rules" / "java").mkdir(parents=True)
    configs, custom, rulesets = resolve_configs(tmp_path)
    assert len(configs) == 2 and custom == ["rules/seniordev_java.yaml"] and rulesets == ["community:java"]
    configs, custom, rulesets = resolve_configs(tmp_path, no_community=True)
    assert len(configs) == 1 and rulesets == []

def test_missing_community_folder_gives_clear_error(tmp_path):
    from semgrep_integration.config import resolve_configs
    with pytest.raises(SystemExit) as exc:
        resolve_configs(tmp_path, no_community=False)
    assert "Community rules folder not found" in str(exc.value)


# ---------- only the 4 supported types leave the module ----------
FOUR = {"CWE-89", "CWE-22", "CWE-79", "CWE-78"}


def test_only_the_four_types_are_output(tmp_path):
    raw = load("raw_old_and_registry.json")
    # add a rule that is outside our scope (CWE-502) and one with no CWE at all
    base = raw["results"][0]
    out_of_scope = json.loads(json.dumps(base))
    out_of_scope["check_id"] = "x.deserialization"
    out_of_scope["extra"]["metadata"] = {"cwe": ["CWE-502: Deserialization of Untrusted Data"]}
    no_cwe = json.loads(json.dumps(base))
    no_cwe["check_id"] = "x.something-random"
    no_cwe["extra"]["metadata"] = {}
    raw["results"] += [out_of_scope, no_cwe]
    out = normalize(raw, tmp_path, "pr-1", [], [])
    validate(out, SCHEMA)
    assert out["findings"] and {f["cwe"]["id"] for f in out["findings"]} <= FOUR
    assert all(f["vulnerability_type"] in {"sql_injection", "path_traversal", "xss", "os_command_injection"}
               for f in out["findings"])
    assert out["summary"]["dropped_out_of_scope"] >= 2
    assert out["summary"]["total"] == len(out["findings"])


def test_cwe_variant_is_reported_as_the_main_cwe():
    vtype, cwe = map_finding({"cwe": ["CWE-564: Hibernate SQL injection"]}, "x")
    assert vtype == "sql_injection" and cwe["id"] == "CWE-89" and cwe["original_id"] == "CWE-564"


def test_local_community_rule_id_prefix_is_stripped():
    from semgrep_integration.normalize import _short_rule_id
    rid, src = _short_rule_id("C.Users.someone.proj.semgrep-community-rules.java.lang.security.audit.xss.no-direct-response-writer")
    assert rid == "java.lang.security.audit.xss.no-direct-response-writer" and src == "registry"
