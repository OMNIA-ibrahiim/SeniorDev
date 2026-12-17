import logging
from pathlib import Path
from typing import Optional

from ..models.finding import Finding
from .knowledge_retriever import KnowledgeRetriever
from .code_retriever import CodeRetriever
from .graph_retriever import GraphRetriever
from .helper_retriever import HelperRetriever
from .evidence_formatter import EvidenceFormatter

log = logging.getLogger(__name__)


class RetrievalOrchestrator:
    def __init__(self, repo_root: Optional[Path] = None):
        self.knowledge = KnowledgeRetriever()
        self.code = CodeRetriever(repo_root)
        self.graph = GraphRetriever(repo_root)
        self.helpers = HelperRetriever(repo_root)
        self.fmt = EvidenceFormatter()

    def retrieve(self, finding: Finding):
        groups = [self.fmt.format_knowledge_evidence(self.knowledge.retrieve(finding))]
        for retriever in (self.code, self.graph, self.helpers):
            try:
                groups.append(retriever.retrieve(finding))
            except Exception as e:   # one bad source must not stop the agent
                log.warning("%s failed for %s: %s", type(retriever).__name__, finding.finding_id, e)
        return self.merge_evidence(groups)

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
