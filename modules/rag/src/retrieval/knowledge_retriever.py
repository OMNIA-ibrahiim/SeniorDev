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
    def retrieve(self, finding: Finding, k=5):
        """Security findings -> CWE/CVE entries. Performance findings -> performance patterns."""
        if finding.source == "performance":
            return self.retrieve_performance(finding, k)
        return self.retrieve_cwe(finding, k)

    def retrieve_cwe(self, finding: Finding, k=5):
        """Mix: CWE entries (explanation + mitigation), one secure-coding guide with a Java fix example,
        then a few real CVEs. Searching all kinds together let long CVE texts crowd out the CWE entry
        (seen on the XSS demo), so each kind gets its own slots."""
        q = f"{finding.finding_type}. {finding.description}"
        cwe = guess_cwe(finding)
        n_cve = min(2, k // 2)
        guides = hybrid_search(q, 1, cwe_id=cwe, kind="guide")
        hits = (hybrid_search(q, k - n_cve - len(guides), cwe_id=cwe, kind="cwe") + guides
                + hybrid_search(q, n_cve, cwe_id=cwe, kind="cve"))
        return hits or hybrid_search(q, k)

    def retrieve_performance(self, finding: Finding, k=5):
        q = f"{finding.finding_type}. {finding.description} {finding.code_snippet[:300]}"
        return hybrid_search(q, k, kind="pattern")

    def retrieve_documentation(self, query: str, k=5, kind=None):
        return hybrid_search(query, k, kind=kind)
