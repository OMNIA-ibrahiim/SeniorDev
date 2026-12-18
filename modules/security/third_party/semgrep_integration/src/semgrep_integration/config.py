"""Which Semgrep rules to use. The default combines project and community rules."""
from pathlib import Path

CUSTOM_RULES = "rules/seniordev_java.yaml"
DEFAULT_COMMUNITY = "semgrep-community-rules/java"   # a local clone of github.com/semgrep/semgrep-rules (java folder)


def resolve_configs(root, no_custom=False, no_community=False, community=None, registry=False, extra=()):
    """Return (configs, custom_rules, rulesets).

    configs      list handed to `semgrep --config` (absolute paths for local rules)
    custom_rules names of our own rule files (for the output's scanner.custom_rules)
    rulesets     every other rule source (for scanner.rulesets)
    """
    root = Path(root)
    configs, custom_rules, rulesets = [], [], []
    if not no_custom:
        configs.append(str((root / CUSTOM_RULES).resolve()))
        custom_rules.append(CUSTOM_RULES)
    if not no_community:
        path = Path(community) if community else root / DEFAULT_COMMUNITY
        if not path.exists():
            raise SystemExit(
                f"Community rules folder not found: {path}\n"
                f"  -> copy your semgrep-community-rules folder next to run_demo.py (it must contain 'java'),\n"
                f"  -> or pass --community <path to its java folder>, or --registry to use p/java from the internet,\n"
                f"  -> pass no_community=True to use only our rules.")
        configs.append(str(path.resolve()))
        rulesets.append(f"community:{path.name}")
    if registry:
        configs.append("p/java")
        rulesets.append("p/java")
    for e in extra:
        configs.append(e)
        rulesets.append(e)
    return configs, custom_rules, rulesets
