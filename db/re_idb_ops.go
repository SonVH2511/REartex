package db

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/Autumn-27/artex/re"
)

var ErrREIDBOpNotFound = errors.New("RE IDB op not found")

func (d *DB) InsertREIDBOp(op re.IDBOp) (*re.IDBOp, error) {
	if d == nil {
		return nil, errors.New("nil DB")
	}
	if op.Author == "" {
		op.Author = "analyst"
	}
	var symID sql.NullInt64
	if op.SymbolID != nil && *op.SymbolID > 0 {
		symID = sql.NullInt64{Int64: *op.SymbolID, Valid: true}
	}
	err := d.QueryRow(`
INSERT INTO re_idb_ops(
    task_id, artifact_id, op_kind, va, func_va, symbol_id,
    target_name, old_value, new_value, original_bytes, patched_bytes,
    byte_len, synced_to_idb, reverted, author, note
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
RETURNING id, created_at`,
		op.TaskID, op.ArtifactID, op.OpKind, int64(op.VA), uint64PtrToNullInt64(op.FuncVA), symID,
		utf8Clean(op.TargetName), utf8Clean(op.OldValue), utf8Clean(op.NewValue),
		strings.ToUpper(strings.TrimSpace(op.OriginalBytes)), strings.ToUpper(strings.TrimSpace(op.PatchedBytes)),
		op.ByteLen, op.SyncedToIDB, op.Reverted, utf8Clean(op.Author), utf8Clean(op.Note),
	).Scan(&op.ID, &op.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &op, nil
}

// InsertREIDBOpsTx atomically persists a validated batch of IDB ops inside one SQL
// transaction so a failure on a later item never leaves earlier items committed.
func (d *DB) InsertREIDBOpsTx(ops []re.IDBOp) ([]re.IDBOp, error) {
	if d == nil {
		return nil, errors.New("nil DB")
	}
	if len(ops) == 0 {
		return nil, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	saved := make([]re.IDBOp, 0, len(ops))
	for _, op := range ops {
		if op.Author == "" {
			op.Author = "analyst"
		}
		var symID sql.NullInt64
		if op.SymbolID != nil && *op.SymbolID > 0 {
			symID = sql.NullInt64{Int64: *op.SymbolID, Valid: true}
		}
		if err := tx.QueryRow(`
INSERT INTO re_idb_ops(
    task_id, artifact_id, op_kind, va, func_va, symbol_id,
    target_name, old_value, new_value, original_bytes, patched_bytes,
    byte_len, synced_to_idb, reverted, author, note
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
RETURNING id, created_at`,
			op.TaskID, op.ArtifactID, op.OpKind, int64(op.VA), uint64PtrToNullInt64(op.FuncVA), symID,
			utf8Clean(op.TargetName), utf8Clean(op.OldValue), utf8Clean(op.NewValue),
			strings.ToUpper(strings.TrimSpace(op.OriginalBytes)), strings.ToUpper(strings.TrimSpace(op.PatchedBytes)),
			op.ByteLen, op.SyncedToIDB, op.Reverted, utf8Clean(op.Author), utf8Clean(op.Note),
		).Scan(&op.ID, &op.CreatedAt); err != nil {
			return nil, err
		}
		saved = append(saved, op)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

func (d *DB) ListREIDBOps(taskID, artifactID int64, includeReverted bool) ([]re.IDBOp, error) {
	if d == nil {
		return nil, errors.New("nil DB")
	}
	q := `
SELECT id, task_id, artifact_id, op_kind, va, func_va, symbol_id,
       target_name, old_value, new_value, original_bytes, patched_bytes,
       byte_len, synced_to_idb, reverted, author, note, created_at
FROM re_idb_ops
WHERE task_id = $1 AND artifact_id = $2`
	if !includeReverted {
		q += ` AND NOT reverted`
	}
	q += ` ORDER BY id DESC LIMIT 500`

	rows, err := d.Query(q, taskID, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []re.IDBOp
	for rows.Next() {
		var (
			op     re.IDBOp
			va     int64
			funcVA sql.NullInt64
			symID  sql.NullInt64
		)
		if err := rows.Scan(
			&op.ID, &op.TaskID, &op.ArtifactID, &op.OpKind, &va, &funcVA, &symID,
			&op.TargetName, &op.OldValue, &op.NewValue, &op.OriginalBytes, &op.PatchedBytes,
			&op.ByteLen, &op.SyncedToIDB, &op.Reverted, &op.Author, &op.Note, &op.CreatedAt,
		); err != nil {
			return nil, err
		}
		op.VA = uint64(va)
		op.FuncVA = nullInt64ToUint64Ptr(funcVA)
		if symID.Valid {
			v := symID.Int64
			op.SymbolID = &v
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// ListActiveREIDBOpsAsc returns all non-reverted ops in chronological order (oldest -> newest)
// for deterministic patch overlay, linear view rendering, and IDAPython script export.
func (d *DB) ListActiveREIDBOpsAsc(taskID, artifactID int64) ([]re.IDBOp, error) {
	if d == nil {
		return nil, errors.New("nil DB")
	}
	rows, err := d.Query(`
SELECT id, task_id, artifact_id, op_kind, va, func_va, symbol_id,
       target_name, old_value, new_value, original_bytes, patched_bytes,
       byte_len, synced_to_idb, reverted, author, note, created_at
FROM re_idb_ops
WHERE task_id = $1 AND artifact_id = $2 AND NOT reverted
ORDER BY id ASC`, taskID, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []re.IDBOp
	for rows.Next() {
		var (
			op     re.IDBOp
			va     int64
			funcVA sql.NullInt64
			symID  sql.NullInt64
		)
		if err := rows.Scan(
			&op.ID, &op.TaskID, &op.ArtifactID, &op.OpKind, &va, &funcVA, &symID,
			&op.TargetName, &op.OldValue, &op.NewValue, &op.OriginalBytes, &op.PatchedBytes,
			&op.ByteLen, &op.SyncedToIDB, &op.Reverted, &op.Author, &op.Note, &op.CreatedAt,
		); err != nil {
			return nil, err
		}
		op.VA = uint64(va)
		op.FuncVA = nullInt64ToUint64Ptr(funcVA)
		if symID.Valid {
			v := symID.Int64
			op.SymbolID = &v
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

func (d *DB) GetREIDBOp(taskID, artifactID, opID int64) (*re.IDBOp, error) {
	var (
		op     re.IDBOp
		va     int64
		funcVA sql.NullInt64
		symID  sql.NullInt64
	)
	err := d.QueryRow(`
SELECT id, task_id, artifact_id, op_kind, va, func_va, symbol_id,
       target_name, old_value, new_value, original_bytes, patched_bytes,
       byte_len, synced_to_idb, reverted, author, note, created_at
FROM re_idb_ops
WHERE task_id = $1 AND artifact_id = $2 AND id = $3`, taskID, artifactID, opID).Scan(
		&op.ID, &op.TaskID, &op.ArtifactID, &op.OpKind, &va, &funcVA, &symID,
		&op.TargetName, &op.OldValue, &op.NewValue, &op.OriginalBytes, &op.PatchedBytes,
		&op.ByteLen, &op.SyncedToIDB, &op.Reverted, &op.Author, &op.Note, &op.CreatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, ErrREIDBOpNotFound
	}
	if err != nil {
		return nil, err
	}
	op.VA = uint64(va)
	op.FuncVA = nullInt64ToUint64Ptr(funcVA)
	if symID.Valid {
		v := symID.Int64
		op.SymbolID = &v
	}
	return &op, nil
}

func (d *DB) MarkREIDBOpReverted(taskID, artifactID, opID int64) error {
	res, err := d.Exec(`UPDATE re_idb_ops SET reverted = true WHERE task_id = $1 AND artifact_id = $2 AND id = $3`, taskID, artifactID, opID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrREIDBOpNotFound
	}
	return nil
}

func (d *DB) MarkREIDBOpSynced(opID int64, synced bool) error {
	res, err := d.Exec(`UPDATE re_idb_ops SET synced_to_idb = $2 WHERE id = $1 AND NOT reverted`, opID, synced)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrREIDBOpNotFound
	}
	return nil
}

// UpsertRESymbolOverrideForTask stores a task-scoped native symbol override keyed by
// (task_id, artifact_id, va), leaving shared baseline re_symbols rows untouched so
// sibling tasks sharing the same binary SHA-256 never see each other's renames,
// signatures, pseudocode, or disassembly mutations.
func (d *DB) UpsertRESymbolOverrideForTask(taskID, artifactID int64, sym re.Symbol) (*re.Symbol, error) {
	if d == nil || taskID <= 0 || artifactID <= 0 || sym.VA == nil {
		return nil, errors.New("invalid task_id, artifact_id, or nil VA")
	}
	_, err := d.Exec(`
INSERT INTO re_task_symbol_overrides(
    task_id, artifact_id, va, kind, name, demangled_name, section,
    rva, file_offset, size, pseudocode, disasm, signature, confidence, source
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT (task_id, artifact_id, va) DO UPDATE SET
    kind           = CASE WHEN EXCLUDED.kind <> ''           THEN EXCLUDED.kind           ELSE re_task_symbol_overrides.kind END,
    name           = CASE WHEN EXCLUDED.name <> ''           THEN EXCLUDED.name           ELSE re_task_symbol_overrides.name END,
    demangled_name = CASE WHEN EXCLUDED.demangled_name <> '' THEN EXCLUDED.demangled_name ELSE re_task_symbol_overrides.demangled_name END,
    section        = CASE WHEN EXCLUDED.section <> ''        THEN EXCLUDED.section        ELSE re_task_symbol_overrides.section END,
    rva            = COALESCE(EXCLUDED.rva, re_task_symbol_overrides.rva),
    file_offset    = COALESCE(EXCLUDED.file_offset, re_task_symbol_overrides.file_offset),
    size           = CASE WHEN EXCLUDED.size > 0             THEN EXCLUDED.size           ELSE re_task_symbol_overrides.size END,
    pseudocode     = CASE WHEN EXCLUDED.pseudocode <> ''     THEN EXCLUDED.pseudocode     ELSE re_task_symbol_overrides.pseudocode END,
    disasm         = CASE WHEN EXCLUDED.disasm <> ''         THEN EXCLUDED.disasm         ELSE re_task_symbol_overrides.disasm END,
    signature      = CASE WHEN EXCLUDED.signature <> ''      THEN EXCLUDED.signature      ELSE re_task_symbol_overrides.signature END,
    confidence     = CASE WHEN EXCLUDED.confidence <> ''     THEN EXCLUDED.confidence     ELSE re_task_symbol_overrides.confidence END,
    source         = CASE WHEN EXCLUDED.source <> ''         THEN EXCLUDED.source         ELSE re_task_symbol_overrides.source END`,
		taskID, artifactID, int64(*sym.VA),
		utf8Clean(sym.Kind), utf8Clean(sym.Name), utf8Clean(sym.DemangledName), utf8Clean(sym.Section),
		uint64PtrToNullInt64(sym.RVA), uint64PtrToNullInt64(sym.FileOffset), int64(sym.Size),
		utf8Clean(sym.Pseudocode), utf8Clean(sym.Disasm), utf8Clean(sym.Signature),
		utf8Clean(sym.Confidence), utf8Clean(sym.Source),
	)
	if err != nil {
		return nil, err
	}
	d.inventoryChanged(taskID)
	if merged, gErr := d.GetRESymbolByVA(taskID, artifactID, *sym.VA); gErr == nil && merged != nil {
		return merged, nil
	}
	sym.ArtifactID = artifactID
	return &sym, nil
}

// UpsertRESymbolFieldOverrideForTask persists a lightweight task-scoped name and/or signature
// override (used when native IDA sync is pending or offline) without touching shared re_symbols.
func (d *DB) UpsertRESymbolFieldOverrideForTask(taskID, artifactID int64, va uint64, name, signature string) error {
	if d == nil || taskID <= 0 || artifactID <= 0 {
		return errors.New("invalid task_id or artifact_id")
	}
	cleanName := utf8Clean(name)
	cleanSig := utf8Clean(signature)
	if cleanName == "" && cleanSig == "" {
		return nil
	}
	_, err := d.Exec(`
INSERT INTO re_task_symbol_overrides(task_id, artifact_id, va, name, signature)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (task_id, artifact_id, va) DO UPDATE SET
    name      = CASE WHEN EXCLUDED.name <> ''      THEN EXCLUDED.name      ELSE re_task_symbol_overrides.name END,
    signature = CASE WHEN EXCLUDED.signature <> '' THEN EXCLUDED.signature ELSE re_task_symbol_overrides.signature END`,
		taskID, artifactID, int64(va), cleanName, cleanSig,
	)
	if err == nil {
		d.inventoryChanged(taskID)
	}
	return err
}

// ClearRESymbolFieldOverrideForTask clears name and/or signature override fields for a task VA,
// deleting the row automatically when no override fields remain populated.
func (d *DB) ClearRESymbolFieldOverrideForTask(taskID, artifactID int64, va uint64, clearName, clearSig bool) error {
	if d == nil || taskID <= 0 || artifactID <= 0 {
		return errors.New("invalid task_id or artifact_id")
	}
	if _, err := d.Exec(`
UPDATE re_task_symbol_overrides SET
    name      = CASE WHEN $4 THEN '' ELSE name END,
    signature = CASE WHEN $5 THEN '' ELSE signature END
WHERE task_id = $1 AND artifact_id = $2 AND va = $3`,
		taskID, artifactID, int64(va), clearName, clearSig,
	); err != nil {
		return err
	}
	d.inventoryChanged(taskID)
	_, err := d.Exec(`
DELETE FROM re_task_symbol_overrides
WHERE task_id = $1 AND artifact_id = $2 AND va = $3
  AND kind = '' AND name = '' AND demangled_name = '' AND section = ''
  AND size = 0 AND pseudocode = '' AND disasm = '' AND signature = ''`,
		taskID, artifactID, int64(va),
	)
	return err
}

// DeleteRESymbolOverrideForTask removes a task-scoped override row so baseline re_symbols shows through.
func (d *DB) DeleteRESymbolOverrideForTask(taskID, artifactID int64, va uint64) error {
	if d == nil || taskID <= 0 || artifactID <= 0 {
		return errors.New("invalid task_id or artifact_id")
	}
	_, err := d.Exec(`DELETE FROM re_task_symbol_overrides WHERE task_id = $1 AND artifact_id = $2 AND va = $3`,
		taskID, artifactID, int64(va))
	if err == nil {
		d.inventoryChanged(taskID)
	}
	return err
}

// HasTaskSymbolOverride reports whether a task currently holds an override row at va.
func (d *DB) HasTaskSymbolOverride(taskID, artifactID int64, va uint64) (bool, error) {
	if d == nil || taskID <= 0 || artifactID <= 0 {
		return false, nil
	}
	var exists bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM re_task_symbol_overrides WHERE task_id = $1 AND artifact_id = $2 AND va = $3)`,
		taskID, artifactID, int64(va)).Scan(&exists)
	return exists, err
}

// HasActiveREIDBOps reports whether a task has any non-reverted IDB operations for artifactID.
func (d *DB) HasActiveREIDBOps(taskID, artifactID int64) (bool, error) {
	if d == nil || taskID <= 0 || artifactID <= 0 {
		return false, nil
	}
	var exists bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM re_idb_ops WHERE task_id = $1 AND artifact_id = $2 AND NOT reverted)`,
		taskID, artifactID).Scan(&exists)
	return exists, err
}

// ListRESymbolsInVARange returns all indexed functions/symbols whose VA falls within [startVA, endVA)
// (or whose body spans startVA), merged with task-scoped symbol overrides when taskID > 0.
func (d *DB) ListRESymbolsInVARange(taskID, artifactID int64, startVA, endVA uint64) ([]re.Symbol, error) {
	if d == nil {
		return nil, errors.New("nil DB")
	}
	lowerBound := uint64(0)
	if startVA > 1<<20 {
		lowerBound = startVA - (1 << 20)
	}
	rows, err := d.Query(`
SELECT id, kind, name, demangled_name, section, va, size, signature
FROM (
    SELECT s.id,
           COALESCE(NULLIF(ov.kind, ''), s.kind) AS kind,
           COALESCE(NULLIF(ov.name, ''), s.name) AS name,
           COALESCE(NULLIF(ov.demangled_name, ''), s.demangled_name) AS demangled_name,
           COALESCE(NULLIF(ov.section, ''), s.section) AS section,
           s.va,
           CASE WHEN COALESCE(ov.size, 0) > 0 THEN ov.size ELSE s.size END AS size,
           COALESCE(NULLIF(ov.signature, ''), s.signature) AS signature
    FROM re_symbols s
    LEFT JOIN re_task_symbol_overrides ov
           ON $5 > 0 AND ov.task_id = $5 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
    WHERE s.artifact_id = $1 AND s.va IS NOT NULL AND s.va >= $4 AND s.va < $3
      AND (
        s.va >= $2
        OR s.va + GREATEST(CASE WHEN COALESCE(ov.size, 0) > 0 THEN ov.size ELSE s.size END, 1) > $2
      )
    UNION ALL
    SELECT 0::bigint AS id,
           COALESCE(NULLIF(ov.kind, ''), 'function') AS kind,
           ov.name,
           ov.demangled_name,
           ov.section,
           ov.va,
           ov.size,
           ov.signature
    FROM re_task_symbol_overrides ov
    WHERE $5 > 0 AND ov.task_id = $5 AND ov.artifact_id = $1
      AND ov.va >= $4 AND ov.va < $3
      AND (ov.va >= $2 OR ov.va + GREATEST(ov.size, 1) > $2)
      AND NOT EXISTS (
        SELECT 1 FROM re_symbols s2 WHERE s2.artifact_id = ov.artifact_id AND s2.va = ov.va
      )
) merged
ORDER BY va ASC, id DESC
LIMIT 200`, artifactID, int64(startVA), int64(endVA), int64(lowerBound), taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seenVA := make(map[uint64]bool)
	var out []re.Symbol
	for rows.Next() {
		var (
			s  re.Symbol
			va int64
			sz int64
		)
		if err := rows.Scan(&s.ID, &s.Kind, &s.Name, &s.DemangledName, &s.Section, &va, &sz, &s.Signature); err != nil {
			return nil, err
		}
		u := uint64(va)
		if seenVA[u] {
			continue
		}
		seenVA[u] = true
		s.ArtifactID = artifactID
		s.VA = &u
		if sz > 0 {
			s.Size = uint64(sz)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListREXrefsInTargetRange returns incoming cross-references targeting any VA in [startVA, endVA)
// so whole-program IDA View-A can render `; DATA XREF: <caller>↑r` directly on data/GOT/IAT lines.
func (d *DB) ListREXrefsInTargetRange(taskID, artifactID int64, startVA, endVA uint64) ([]re.Xref, error) {
	if d == nil {
		return nil, errors.New("nil DB")
	}
	rows, err := d.Query(`
SELECT id, analysis_id, from_va, from_symbol, to_va, to_symbol, kind, resolution, source
FROM re_xrefs
WHERE artifact_id = $1
  AND (task_id IS NULL OR task_id = $4)
  AND to_va IS NOT NULL AND to_va >= $2 AND to_va < $3
ORDER BY to_va ASC, from_va ASC
LIMIT 500`, artifactID, int64(startVA), int64(endVA), taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []re.Xref
	for rows.Next() {
		var (
			x      re.Xref
			fromVA sql.NullInt64
			toVA   sql.NullInt64
		)
		if err := rows.Scan(&x.ID, &x.AnalysisID, &fromVA, &x.FromSymbol, &toVA, &x.ToSymbol, &x.Kind, &x.Resolution, &x.Source); err != nil {
			return nil, err
		}
		x.ArtifactID = artifactID
		x.FromVA = nullInt64ToUint64Ptr(fromVA)
		x.ToVA = nullInt64ToUint64Ptr(toVA)
		out = append(out, x)
	}
	return out, rows.Err()
}

// ListRESymbolNameMap returns a bounded VA -> display name lookup for functions/symbols in an artifact,
// overlaid with task-scoped symbol overrides when taskID > 0.
func (d *DB) ListRESymbolNameMap(taskID, artifactID int64, limit int) (map[uint64]string, error) {
	if d == nil {
		return nil, errors.New("nil DB")
	}
	if limit <= 0 || limit > 20000 {
		limit = 10000
	}
	rows, err := d.Query(`
SELECT s.va, COALESCE(NULLIF(ov.name, ''), s.name) AS name
FROM re_symbols s
LEFT JOIN re_task_symbol_overrides ov
       ON $3 > 0 AND ov.task_id = $3 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
WHERE s.artifact_id = $1 AND s.va IS NOT NULL AND COALESCE(NULLIF(ov.name, ''), s.name) <> ''
ORDER BY CASE WHEN COALESCE(NULLIF(ov.kind, ''), s.kind) = 'function' THEN 0 ELSE 1 END, s.id DESC
LIMIT $2`, artifactID, limit, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[uint64]string)
	for rows.Next() {
		var (
			va   int64
			name string
		)
		if err := rows.Scan(&va, &name); err != nil {
			return nil, err
		}
		u := uint64(va)
		if _, exists := out[u]; !exists {
			out[u] = name
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if taskID > 0 {
		ovRows, oErr := d.Query(`
SELECT va, name
FROM re_task_symbol_overrides
WHERE task_id = $1 AND artifact_id = $2 AND name <> ''`, taskID, artifactID)
		if oErr != nil {
			return nil, oErr
		}
		defer ovRows.Close()
		for ovRows.Next() {
			var (
				va   int64
				name string
			)
			if err := ovRows.Scan(&va, &name); err != nil {
				return nil, err
			}
			out[uint64(va)] = name
		}
		if err := ovRows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ApplyNativeDisplayOps runs only on request-local symbol copies after all writes.
func (d *DB) ApplyNativeDisplayOps(taskID, artifactID int64, sym *re.Symbol) error {
	if sym == nil || re.IsManagedSource(sym.Source) {
		return nil
	}
	ops, err := d.ListActiveREIDBOpsAsc(taskID, artifactID)
	if err != nil {
		return err
	}
	re.ApplyNativeDisplayOverlay(sym, ops)
	return nil
}
