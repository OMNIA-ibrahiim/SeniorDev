CREATE TABLE IF NOT EXISTS kb_entries (
    id          BIGSERIAL PRIMARY KEY,
    source_ref  TEXT UNIQUE NOT NULL,   -- e.g. 'CWE-89#mitigation_2', used as the citation
    kind        TEXT NOT NULL,          -- 'cwe' | 'cve' | 'guide' | 'pattern'
    cwe_id      TEXT,
    title       TEXT,
    text        TEXT NOT NULL,
    metadata    JSONB DEFAULT '{}'::jsonb,
    embedding   vector(768),
    tsv         tsvector GENERATED ALWAYS AS
                (to_tsvector('english', coalesce(title,'') || ' ' || text)) STORED
);
CREATE INDEX IF NOT EXISTS kb_entries_tsv_idx ON kb_entries USING GIN (tsv);
CREATE INDEX IF NOT EXISTS kb_entries_emb_idx ON kb_entries USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS kb_entries_cwe_idx ON kb_entries (cwe_id);
