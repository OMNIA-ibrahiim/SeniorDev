CREATE TABLE IF NOT EXISTS rag_findings (
    finding_id  TEXT PRIMARY KEY,
    run_id      TEXT,
    pillar      TEXT NOT NULL,            -- 'security' | 'performance'
    severity    TEXT,
    status      TEXT NOT NULL DEFAULT 'received',   -- received | fix_proposed | abstained
    payload     JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS rag_fix_attempts (
    id             BIGSERIAL PRIMARY KEY,
    finding_id     TEXT NOT NULL REFERENCES rag_findings(finding_id) ON DELETE CASCADE,
    attempt        INT NOT NULL,
    status         TEXT NOT NULL,         -- 'answered' | 'abstained'
    explanation    TEXT,
    citations      JSONB NOT NULL DEFAULT '[]',
    fix_summary    TEXT,
    patch          TEXT,                  -- unified diff
    fix_confidence REAL,
    evidence_ids   TEXT[] NOT NULL DEFAULT '{}',
    result         JSONB NOT NULL,        -- the full contract output
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, attempt)
);
