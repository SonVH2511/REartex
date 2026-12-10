-- Reverse Engineering (RE) peer domain, content-addressed artifacts, symbols,
-- cross-references, analyst annotations, and finding-artifact provenance bindings.

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS domain TEXT NOT NULL DEFAULT 'pentest';
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_domain_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_domain_check CHECK (domain IN ('pentest', 're'));
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS re_profile JSONB NOT NULL DEFAULT '{}'::jsonb;
CREATE INDEX IF NOT EXISTS idx_tasks_domain ON tasks(domain, created_at DESC) WHERE deleted_at IS NULL;

ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS domain TEXT NOT NULL DEFAULT 'pentest';
ALTER TABLE task_templates DROP CONSTRAINT IF EXISTS task_templates_domain_check;
ALTER TABLE task_templates ADD CONSTRAINT task_templates_domain_check CHECK (domain IN ('pentest', 're'));
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS re_profile JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS re_artifacts (
    id          BIGSERIAL PRIMARY KEY,
    sha256      TEXT NOT NULL UNIQUE,
    size        BIGINT NOT NULL CHECK (size >= 0),
    filename    TEXT NOT NULL DEFAULT '',
    format      TEXT NOT NULL DEFAULT 'raw-binary',
    arch        TEXT NOT NULL DEFAULT '',
    endianness  TEXT NOT NULL DEFAULT '',
    bits        INTEGER NOT NULL DEFAULT 0,
    hashes      JSONB NOT NULL DEFAULT '{}'::jsonb,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    address_map JSONB NOT NULL DEFAULT '{}'::jsonb,
    company_id  BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_artifacts_format ON re_artifacts(format, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_re_artifacts_company ON re_artifacts(company_id) WHERE company_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS task_artifacts (
    task_id            BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    artifact_id        BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    role               TEXT NOT NULL DEFAULT 'primary',
    provenance         TEXT NOT NULL DEFAULT 'operator_upload',
    parent_artifact_id BIGINT REFERENCES re_artifacts(id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, artifact_id)
);
CREATE INDEX IF NOT EXISTS idx_task_artifacts_artifact ON task_artifacts(artifact_id, task_id);

CREATE TABLE IF NOT EXISTS re_analysis_records (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    artifact_id      BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    provider         TEXT NOT NULL,
    provider_version TEXT NOT NULL DEFAULT '',
    analyst          TEXT NOT NULL DEFAULT '',
    sharing_notice   TEXT NOT NULL DEFAULT '',
    summary          JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_analysis_artifact ON re_analysis_records(artifact_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_re_analysis_task ON re_analysis_records(task_id, id DESC) WHERE task_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS re_symbols (
    id             BIGSERIAL PRIMARY KEY,
    artifact_id    BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    analysis_id    BIGINT REFERENCES re_analysis_records(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL DEFAULT 'function',
    name           TEXT NOT NULL,
    demangled_name TEXT NOT NULL DEFAULT '',
    section        TEXT NOT NULL DEFAULT '',
    va             BIGINT,
    rva            BIGINT,
    file_offset    BIGINT,
    size           BIGINT NOT NULL DEFAULT 0,
    pseudocode     TEXT NOT NULL DEFAULT '',
    disasm         TEXT NOT NULL DEFAULT '',
    signature      TEXT NOT NULL DEFAULT '',
    confidence     TEXT NOT NULL DEFAULT 'observed',
    source         TEXT NOT NULL DEFAULT 'go-native',
    attrs          JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_symbols_artifact ON re_symbols(artifact_id, kind, id);
CREATE INDEX IF NOT EXISTS idx_re_symbols_va ON re_symbols(artifact_id, va) WHERE va IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_re_symbols_name ON re_symbols(artifact_id, name);

CREATE TABLE IF NOT EXISTS re_xrefs (
    id          BIGSERIAL PRIMARY KEY,
    artifact_id BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    analysis_id BIGINT REFERENCES re_analysis_records(id) ON DELETE CASCADE,
    from_symbol TEXT NOT NULL DEFAULT '',
    from_va     BIGINT,
    to_symbol   TEXT NOT NULL DEFAULT '',
    to_va       BIGINT,
    kind        TEXT NOT NULL DEFAULT 'call',
    resolution  TEXT NOT NULL DEFAULT 'observed',
    source      TEXT NOT NULL DEFAULT 'go-native',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_xrefs_to_va ON re_xrefs(artifact_id, to_va) WHERE to_va IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_re_xrefs_from_va ON re_xrefs(artifact_id, from_va) WHERE from_va IS NOT NULL;

CREATE TABLE IF NOT EXISTS re_annotations (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    artifact_id  BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    symbol_id    BIGINT REFERENCES re_symbols(id) ON DELETE SET NULL,
    va           BIGINT,
    rva          BIGINT,
    file_offset  BIGINT,
    renamed_to   TEXT NOT NULL DEFAULT '',
    label        TEXT NOT NULL DEFAULT '',
    comment      TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'observation' CHECK (status IN ('observation', 'hypothesis', 'verified')),
    evidence_ref TEXT NOT NULL DEFAULT '',
    author       TEXT NOT NULL DEFAULT 'analyst',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_re_annotations_task_art ON re_annotations(task_id, artifact_id, id DESC);
DROP TRIGGER IF EXISTS trg_re_annotations_upd ON re_annotations;
CREATE TRIGGER trg_re_annotations_upd BEFORE UPDATE ON re_annotations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS finding_artifact_bindings (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    artifact_id BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    role        TEXT NOT NULL DEFAULT 'proof' CHECK (role IN ('proof', 'supporting', 'unpatched_baseline', 'patched_target')),
    symbol_name TEXT NOT NULL DEFAULT '',
    va          BIGINT,
    rva         BIGINT,
    file_offset BIGINT,
    byte_len    INTEGER NOT NULL DEFAULT 0,
    excerpt     TEXT NOT NULL DEFAULT '',
    provider    TEXT NOT NULL DEFAULT 'go-native',
    note        TEXT NOT NULL DEFAULT '',
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_artifact_bindings_finding ON finding_artifact_bindings(finding_id, position, id);
