from ..models.finding import Finding
from .knowledge_retriever import KnowledgeRetriever
from .evidence_formatter import EvidenceFormatter

class RetrievalOrchestrator:
    def __init__(self):
        self.knowledge = KnowledgeRetriever()
        self.fmt = EvidenceFormatter()

    def retrieve(self, finding: Finding):
        ev = self.fmt.format_knowledge_evidence(self.knowledge.retrieve(finding))
        # TODO: code + graph evidence once repo index format is known
        return self.merge_evidence([ev])

    def fetch_more_context(self, finding: Finding, missing_info: str):
        kind = "pattern" if finding.source == "performance" else None
        hits = self.knowledge.retrieve_documentation(
            f"{finding.finding_type} {missing_info}", kind=kind)
        return self.fmt.format_knowledge_evidence(hits)

    def merge_evidence(self, results):
        seen = {}
        for group in results:
            for e in group:
                if e.evidence_id not in seen or e.relevance_score > seen[e.evidence_id].relevance_score:
                    seen[e.evidence_id] = e
        return sorted(seen.values(), key=lambda e: e.relevance_score, reverse=True)
