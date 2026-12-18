-- Expand re_idb_ops.op_kind constraint to include data/offset/string ops already
-- handled by server/re_idb_api.go plus define_type and set_num_format for Hex-Rays cleanup.

ALTER TABLE re_idb_ops DROP CONSTRAINT IF EXISTS re_idb_ops_op_kind_check;

ALTER TABLE re_idb_ops ADD CONSTRAINT re_idb_ops_op_kind_check CHECK (op_kind IN (
    'rename_symbol', 'rename_lvar', 'retype_symbol', 'retype_lvar',
    'set_comment', 'patch_bytes', 'undefine', 'make_code', 'make_func',
    'make_data', 'make_offset', 'make_string',
    'define_type', 'set_num_format'
));
