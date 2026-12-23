-- Store per-field provenance and provider diagnostics on task-scoped symbol overrides
-- so task imports and overlays never leak or conflate baseline re_symbols attrs.
ALTER TABLE re_task_symbol_overrides
    ADD COLUMN IF NOT EXISTS attrs JSONB NOT NULL DEFAULT '{}'::jsonb;
