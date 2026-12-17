MAX_CHARS_PER_ITEM = 700

EVIDENCE_PROMPT = """You are a careful reviewer. Decide whether this finding is real and whether the background knowledge below
can guide a fix. Use ONLY the evidence given. Every evidence item has an id in [brackets].

## Finding
Type: {ftype}
Description: {desc}
Location: {file}, method `{method}`, line {line}

## The code under review (what the finding is about)
{code}

## Background knowledge (GENERAL text about the weakness class; it never mentions this method, that is normal)
{knowledge}

## How to decide
Look at the code under review. Does it contain the problem described in the finding? (For example: user input reaches
a SQL string, a command, a file path or HTML output with no escaping, parameter binding or validation; or the code does
the costly thing the finding names.) The background knowledge is only context for the fix; do not require it to
mention this code.

## Your answer
Return one JSON object with exactly these keys:
  "status": one of
      "supported"             the code under review contains the problem,
      "refuted"               the code visibly handles it already (parameter binding, escaping, validation), so there is no problem,
      "insufficient_evidence" the code is missing or unrelated to the finding, so you cannot tell,
  "reasoning": 1-3 sentences explaining the decision,
  "supporting_evidence_ids": ids of items that support the finding (may be empty),
  "contradicting_evidence_ids": ids of items that contradict it (may be empty),
  "missing_information": what is still needed, as a list of short phrases (empty if status is "supported").
Do not invent ids. Only use ids shown in brackets above.
"""


def _items(evidence) -> str:
    return "\n\n".join(f"[{e.evidence_id}] {e.content[:MAX_CHARS_PER_ITEM].strip()}" for e in evidence) or "(none)"


def format_evidence(evidence) -> str:
    """All evidence in one block (kept for callers that want a flat list)."""
    return "\n\n".join(f"[{e.evidence_id}] ({e.source}) {e.content[:MAX_CHARS_PER_ITEM].strip()}" for e in evidence) or "(none)"


def build_evidence_prompt(finding, evidence) -> str:
    """Code and call-graph evidence first, general knowledge second: a small model weighs the first thing it reads."""
    code = [e for e in evidence if e.source in ("code", "graph")]
    knowledge = [e for e in evidence if e.source == "knowledge"]
    return EVIDENCE_PROMPT.format(
        ftype=finding.finding_type, desc=finding.description, file=finding.file_path,
        method=finding.method_name, line=finding.line_number, code=_items(code), knowledge=_items(knowledge))
