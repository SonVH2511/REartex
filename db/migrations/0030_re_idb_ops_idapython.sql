-- Allow recording bounded IDAPython mutations executed via the managed persistent
-- headless idalib session in re_idb_ops alongside structured ops.

ALTER TABLE re_idb_ops DROP CONSTRAINT IF EXISTS re_idb_ops_op_kind_check;

ALTER TABLE re_idb_ops ADD CONSTRAINT re_idb_ops_op_kind_check CHECK (op_kind IN (
    'rename_symbol', 'rename_lvar', 'retype_symbol', 'retype_lvar',
    'set_comment', 'patch_bytes', 'undefine', 'make_code', 'make_func',
    'make_data', 'make_offset', 'make_string',
    'define_type', 'set_num_format',
    'idapython'
));
