from ..models.finding import Finding
from ..knowledge.search import hybrid_search

CWE_HINTS = {"sql": "CWE-89", "xss": "CWE-79", "cross": "CWE-79",
             "command": "CWE-78", "traversal": "CWE-22", "path": "CWE-22"}

def guess_cwe(f: Finding):
    if f.cwe_id:
        return f.cwe_id
    t = f.finding_type.lower()
    return next((v for k, v in CWE_HINTS.items() if k in t), None)

class KnowledgeRetriever:
    def retrieve_cwe(self, finding: Finding, k=5):
        q = f"{finding.finding_type}. {finding.description}"
        hits = hybrid_search(q, k, cwe_id=guess_cwe(finding))
        return hits or hybrid_search(q, k)   # fallback: no filter

    def retrieve_documentation(self, query: str, k=5):
        return hybrid_search(query, k)