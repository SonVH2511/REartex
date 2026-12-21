-- Add source_type categorization to re_intel_sources and persist structured
-- read-only TI/sandbox lookup records per task.

ALTER TABLE re_intel_sources
    ADD COLUMN IF NOT EXISTS source_type TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS re_ti_lookups (
    id                  BIGSERIAL PRIMARY KEY,
    task_id             BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    indicator           TEXT NOT NULL,
    indicator_type      TEXT NOT NULL DEFAULT '',
    defanged            TEXT NOT NULL DEFAULT '',
    any_hit             BOOLEAN NOT NULL DEFAULT FALSE,
    families_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags_json           JSONB NOT NULL DEFAULT '[]'::jsonb,
    related_hashes_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    sources_json        JSONB NOT NULL DEFAULT '[]'::jsonb,
    pivot_urls_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    policy_note         TEXT NOT NULL DEFAULT '',
    queried_at          TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_ti_lookups_task ON re_ti_lookups(task_id, id DESC);
