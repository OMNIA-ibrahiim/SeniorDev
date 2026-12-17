"""Which CWE a finding is about (no heavy imports: used by retrieval code that must run without the database)."""
from ..models.finding import Finding

CWE_HINTS = {"sql": "CWE-89", "xss": "CWE-79", "cross": "CWE-79",
             "command": "CWE-78", "traversal": "CWE-22", "path": "CWE-22"}

def guess_cwe(f: Finding):
    if f.cwe_id:
        return f.cwe_id
    t = f.finding_type.lower()
    return next((v for k, v in CWE_HINTS.items() if k in t), None)
