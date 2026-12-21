-- Legacy lookups have no request ID. Identical indicators queried intentionally
-- on separate occasions must remain separate snapshots.
ALTER TABLE re_ti_lookups
    ADD COLUMN IF NOT EXISTS request_id VARCHAR(96),
    ADD COLUMN IF NOT EXISTS request_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_re_ti_lookups_request
    ON re_ti_lookups(task_id, request_id) WHERE request_id IS NOT NULL;
