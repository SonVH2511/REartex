-- Milestone A (A4): Structured external intelligence sources and passage-level
-- analytical claims with typed evidence links (no blanket source-level verified flag).

CREATE TABLE IF NOT EXISTS re_intel_sources (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    title            TEXT NOT NULL,
    publisher        TEXT NOT NULL DEFAULT '',
    url              TEXT NOT NULL DEFAULT '',
    published_at     TEXT NOT NULL DEFAULT '',
    updated_at_src   TEXT NOT NULL DEFAULT '',
    accessed_at      TEXT NOT NULL DEFAULT '',
    origin_type      TEXT NOT NULL DEFAULT 'unknown',
    cited_source_id  BIGINT REFERENCES re_intel_sources(id) ON DELETE SET NULL,
    cited_source_ref TEXT NOT NULL DEFAULT '',
    access_status    TEXT NOT NULL DEFAULT 'full_text_read',
    scope_note       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_intel_sources_task ON re_intel_sources(task_id, id);

CREATE TABLE IF NOT EXISTS re_intel_claims (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    statement        TEXT NOT NULL,
    subject          TEXT NOT NULL DEFAULT '',
    timeframe        TEXT NOT NULL DEFAULT '',
    scope            TEXT NOT NULL DEFAULT '',
    confidence       TEXT NOT NULL DEFAULT 'moderate',
    rationale        TEXT NOT NULL DEFAULT '',
    revision_trigger TEXT NOT NULL DEFAULT '',
    category         TEXT NOT NULL DEFAULT 'synthesis',
    evidence_links   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_intel_claims_task ON re_intel_claims(task_id, id);
