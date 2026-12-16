MAX_CHARS_PER_ITEM = 700

EVIDENCE_PROMPT = """You are a careful reviewer. Decide whether the evidence below is enough to explain this finding and fix it.
Use ONLY the evidence given. Every evidence item has an id in [brackets].

## Finding
Type: {ftype}
Description: {desc}
Location: {file}, method `{method}`, line {line}

## Evidence
{evidence}

## Your answer
Return one JSON object with exactly these keys:
  "status": one of
      "supported"             the evidence confirms the problem and shows how to fix it,
      "refuted"               the evidence shows the code is NOT a real problem (for example the input is already sanitized),
      "insufficient_evidence" the evidence is missing, off-topic or too weak to decide,
  "reasoning": 1-3 sentences explaining the decision,
  "supporting_evidence_ids": ids of items that support the finding (may be empty),
  "contradicting_evidence_ids": ids of items that contradict it (may be empty),
  "missing_information": what is still needed, as a list of short phrases (empty if status is "supported").
Do not invent ids. Only use ids shown in brackets above.
"""


def format_evidence(evidence) -> str:
    parts = [f"[{e.evidence_id}] ({e.source}) {e.content[:MAX_CHARS_PER_ITEM].strip()}" for e in evidence]
    return "\n\n".join(parts) or "(none)"


def build_evidence_prompt(finding, evidence) -> str:
    return EVIDENCE_PROMPT.format(
        ftype=finding.finding_type, desc=finding.description, file=finding.file_path,
        method=finding.method_name, line=finding.line_number, evidence=format_evidence(evidence))
