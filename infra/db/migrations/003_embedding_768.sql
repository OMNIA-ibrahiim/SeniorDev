-- CodeRankEmbed produces 768-dim vectors (bge-small was 384). Only touches a database still on the old size;
-- rows are kept, but their embeddings are cleared and must be reloaded with load_kb.py (scripts/build_kb.sh does it).
DO $$
BEGIN
    IF (SELECT atttypmod FROM pg_attribute WHERE attrelid = 'kb_entries'::regclass AND attname = 'embedding') <> 768 THEN
        DROP INDEX IF EXISTS kb_entries_emb_idx;
        ALTER TABLE kb_entries DROP COLUMN embedding;
        ALTER TABLE kb_entries ADD COLUMN embedding vector(768);
        CREATE INDEX kb_entries_emb_idx ON kb_entries USING hnsw (embedding vector_cosine_ops);
    END IF;
END $$;
