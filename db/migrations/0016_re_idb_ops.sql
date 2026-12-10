-- Reverse Engineering IDB mutation & patch ledger (renames, local var renames/retypes,
-- prototypes, comments, undefine, make_code, make_func, and reversible byte patches).
-- Synced directly into the persistent IDA .i64 cache and exported as .i64 / patched binary / .py script.

CREATE TABLE IF NOT EXISTS re_idb_ops (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    artifact_id    BIGINT NOT NULL REFERENCES re_artifacts(id) ON DELETE CASCADE,
    op_kind        TEXT NOT NULL CHECK (op_kind IN (
        'rename_symbol', 'rename_lvar', 'retype_symbol', 'retype_lvar',
        'set_comment', 'patch_bytes', 'undefine', 'make_code', 'make_func'
    )),
    va             BIGINT NOT NULL,
    func_va        BIGINT,
    symbol_id      BIGINT REFERENCES re_symbols(id) ON DELETE SET NULL,
    target_name    TEXT NOT NULL DEFAULT '',
    old_value      TEXT NOT NULL DEFAULT '',
    new_value      TEXT NOT NULL DEFAULT '',
    original_bytes TEXT NOT NULL DEFAULT '',
    patched_bytes  TEXT NOT NULL DEFAULT '',
    byte_len       INTEGER NOT NULL DEFAULT 0,
    synced_to_idb  BOOLEAN NOT NULL DEFAULT false,
    reverted       BOOLEAN NOT NULL DEFAULT false,
    author         TEXT NOT NULL DEFAULT 'analyst',
    note           TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_re_idb_ops_task_art ON re_idb_ops(task_id, artifact_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_re_idb_ops_art_va ON re_idb_ops(artifact_id, va) WHERE NOT reverted;
