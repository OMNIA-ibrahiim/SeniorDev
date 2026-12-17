from ..models.evidence import Evidence

class EvidenceFormatter:
    def format_knowledge_evidence(self, hits):
        top = max((h["score"] for h in hits), default=1) or 1
        return [Evidence(evidence_id=h["source_ref"], source="knowledge",
                         content=h["text"], relevance_score=round(h["score"] / top, 3),
                         similarity=h.get("similarity"), cwe_id=h.get("cwe_id"))
                for h in hits]
