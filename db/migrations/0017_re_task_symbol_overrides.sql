-- Task-scoped native symbol overrides so two tasks sharing the same binary SHA-256
-- (and therefore the same artifact_id and baseline re_symbols rows) keep completely
-- isolated function names, signatures, Hex-Rays pseudocode, disassembly, and sizes.

CREATE TABLE IF NOT EXISTS re_task_symbol_overrides (
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    artifact_id    BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    va             BIGINT NOT NULL,
    kind           TEXT NOT NULL DEFAULT '',
    name           TEXT NOT NULL DEFAULT '',
    demangled_name TEXT NOT NULL DEFAULT '',
    section        TEXT NOT NULL DEFAULT '',
    rva            BIGINT,
    file_offset    BIGINT,
    size           BIGINT NOT NULL DEFAULT 0,
    pseudocode     TEXT NOT NULL DEFAULT '',
    disasm         TEXT NOT NULL DEFAULT '',
    signature      TEXT NOT NULL DEFAULT '',
    confidence     TEXT NOT NULL DEFAULT '',
    source         TEXT NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, artifact_id, va)
);

CREATE INDEX IF NOT EXISTS idx_re_task_sym_ov_lookup
    ON re_task_symbol_overrides(task_id, artifact_id, va);

DROP TRIGGER IF EXISTS trg_re_task_sym_ov_upd ON re_task_symbol_overrides;
CREATE TRIGGER trg_re_task_sym_ov_upd BEFORE UPDATE ON re_task_symbol_overrides
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
