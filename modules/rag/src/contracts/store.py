"""Persist findings and fix attempts (Relational Database box on the architecture slide)."""
from dataclasses import asdict
from typing import List, Optional, Sequence

from psycopg.types.json import Jsonb

from ..knowledge.load_kb import connect
from ..models.finding import Finding

_STATUS = {"answered": "fix_proposed", "abstained": "abstained"}


def save_findings(findings: List[Finding]) -> None:
    with connect() as conn, conn.cursor() as cur:
        for f in findings:
            cur.execute(
                """INSERT INTO rag_findings (finding_id, run_id, pillar, severity, payload)
                   VALUES (%s,%s,%s,%s,%s)
                   ON CONFLICT (finding_id) DO UPDATE SET
                     run_id=EXCLUDED.run_id, severity=EXCLUDED.severity, payload=EXCLUDED.payload""",
                (f.finding_id, f.run_id, f.source, f.severity, Jsonb(asdict(f))))
        conn.commit()


def save_attempt(contract: dict, evidence_ids: Sequence[str] = ()) -> int:
    """Store one agent answer (the dict from to_contract). Returns the attempt number."""
    fid = contract["finding_id"]
    with connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT coalesce(max(attempt), 0) + 1 FROM rag_fix_attempts WHERE finding_id = %s", (fid,))
        n = cur.fetchone()[0]
        cur.execute(
            """INSERT INTO rag_fix_attempts (finding_id, attempt, status, explanation, citations,
                   fix_summary, patch, fix_confidence, evidence_ids, result)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (fid, n, contract["status"], contract.get("explanation"), Jsonb(contract.get("citations") or []),
             contract.get("fix_summary"), contract.get("patch"), contract.get("fix_confidence"),
             list(evidence_ids), Jsonb(contract)))
        cur.execute("UPDATE rag_findings SET status = %s WHERE finding_id = %s",
                    (_STATUS.get(contract["status"], "received"), fid))
        conn.commit()
    return n


def latest_attempt(finding_id: str) -> Optional[dict]:
    with connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT result FROM rag_fix_attempts WHERE finding_id = %s ORDER BY attempt DESC LIMIT 1",
                    (finding_id,))
        row = cur.fetchone()
    return row[0] if row else None
