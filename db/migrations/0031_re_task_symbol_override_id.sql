-- Give each task-scoped symbol override row a stable surrogate ID so overlay-only
-- symbols (imported into a task without a shared re_symbols row at the same VA)
-- receive unique negative API IDs (-(1000000000 + id)) instead of colliding on id=0.
ALTER TABLE re_task_symbol_overrides
    ADD COLUMN IF NOT EXISTS id BIGSERIAL NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_re_task_sym_ov_id
    ON re_task_symbol_overrides(task_id, artifact_id, id);
