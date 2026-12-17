from ..models.finding import Finding
from ..knowledge.search import hybrid_search
from .cwe_hint import CWE_HINTS, guess_cwe  # noqa: F401  (guess_cwe was defined here)

class KnowledgeRetriever:
    def retrieve(self, finding: Finding, k=5):
        """Security findings -> CWE/CVE entries. Performance findings -> performance patterns."""
        if finding.source == "performance":
            return self.retrieve_performance(finding, k)
        return self.retrieve_cwe(finding, k)

    def retrieve_cwe(self, finding: Finding, k=5):
        """Mix: CWE entries (explanation + mitigation), two secure-coding guides with Java fix examples,
        then a real CVE. Searching all kinds together let long CVE texts crowd out the CWE entry
        (seen on the XSS demo), so each kind gets its own slots."""
        q = f"{finding.finding_type}. {finding.description}"
        cwe = guess_cwe(finding)
        n_cve = 1 if k >= 4 else 0       # real CVEs are examples of the problem; the guides are what shows the fix
        guides = hybrid_search(q, 2 if k >= 5 else 1, cwe_id=cwe, kind="guide")
        hits = (hybrid_search(q, k - n_cve - len(guides), cwe_id=cwe, kind="cwe") + guides
                + hybrid_search(q, n_cve, cwe_id=cwe, kind="cve"))
        return hits or hybrid_search(q, k)

    def retrieve_performance(self, finding: Finding, k=5):
        q = f"{finding.finding_type}. {finding.description} {finding.code_snippet[:300]}"
        return hybrid_search(q, k, kind="pattern")

    def retrieve_documentation(self, query: str, k=5, kind=None):
        return hybrid_search(query, k, kind=kind)
