-- Task-scoped cross-references for manual/external analysis imports so two tasks
-- sharing the same binary SHA-256 keep deterministic provider baselines (task_id IS NULL)
-- shared while isolating task-imported edges (task_id = <task_id>).

ALTER TABLE re_xrefs
    ADD COLUMN IF NOT EXISTS task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_re_xrefs_task
    ON re_xrefs(artifact_id, task_id);
