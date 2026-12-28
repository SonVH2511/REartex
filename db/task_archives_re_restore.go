package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// archiveREArtifactIDsQuery returns every re_artifacts.id referenced by task $1
// across task_artifacts, finding_artifact_bindings, and task-scoped RE tables.
func archiveREArtifactIDsQuery() string {
	return `SELECT artifact_id FROM task_artifacts WHERE task_id=$1
UNION SELECT parent_artifact_id FROM task_artifacts WHERE task_id=$1 AND parent_artifact_id IS NOT NULL
UNION SELECT b.artifact_id FROM finding_artifact_bindings b JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1
UNION SELECT artifact_id FROM re_annotations WHERE task_id=$1
UNION SELECT artifact_id FROM re_task_symbol_overrides WHERE task_id=$1
UNION SELECT artifact_id FROM re_idb_ops WHERE task_id=$1
UNION SELECT artifact_id FROM re_iocs WHERE task_id=$1 AND artifact_id IS NOT NULL
UNION SELECT artifact_id FROM re_c2_commands WHERE task_id=$1 AND artifact_id IS NOT NULL
UNION SELECT artifact_id FROM re_poc_media WHERE task_id=$1 AND artifact_id IS NOT NULL
UNION SELECT artifact_id FROM re_xrefs WHERE task_id=$1`
}

// compactTaskArchiveV4Tables removes task-owned auxiliary, ephemeral, and RE
// rows from hot storage after verifySnapshotReadyForCompaction has passed.
// Shared re_artifacts / re_analysis_records / re_symbols / task_id-NULL re_xrefs
// are NEVER deleted here so sibling tasks and other archives stay intact.
func compactTaskArchiveV4Tables(tx *sql.Tx, taskID, expID int64) error {
	// Parents precede children in the registry. Only trusted, explicitly
	// scoped rows are eligible for deletion by task_id.
	for i := len(AllSchemaTablePolicies) - 1; i >= 0; i-- {
		p := AllSchemaTablePolicies[i]
		if p.TaskRowOrder == "" || !p.CompactOnArchive {
			continue
		}
		if _, err := tx.Exec("DELETE FROM "+p.Table+" WHERE task_id=$1", taskID); err != nil {
			return fmt.Errorf("compact %s: %w", p.Table, err)
		}
	}
	stmts := []struct {
		query string
		args  []any
	}{
		// Ephemeral per-task/exploration caches
		{`DELETE FROM llm_context WHERE COALESCE(task_id,'')=$1`, []any{strconv.FormatInt(taskID, 10)}},
		{`DELETE FROM main_sessions WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM activity_outbox WHERE exploration_id=$1`, []any{expID}},
	}
	for _, st := range stmts {
		if _, err := tx.Exec(st.query, st.args...); err != nil {
			return err
		}
	}
	return nil
}

// restoreTaskArchiveV4Tables restores finding children (A01), auxiliary task
// tables, shared RE artifact references, and all 13 RE task-owned tables +
// task-scoped re_xrefs (A02). For legacy v1–v3 archives, it emits explicit
// degradation warnings rather than pretending omitted tables were empty.
func restoreTaskArchiveV4Tables(tx *sql.Tx, taskID int64, snapshot *TaskArchiveSnapshot) ([]string, error) {
	var warnings []string
	if snapshot.FormatVersion < TaskArchiveFormatVersion {
		omitted := OmittedTablesForLegacyVersion(snapshot.FormatVersion)
		if len(omitted) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"legacy archive format v%d predates v%d tables (%s); omitted tables were not captured in this package",
				snapshot.FormatVersion, TaskArchiveFormatVersion, strings.Join(omitted, ", "),
			))
		}
	}

	// 1. Restore / reconcile shared re_artifacts, re_analysis_records, and re_symbols first.
	artMap, artWarnings, err := restoreArchiveREArtifacts(tx, snapshot.Tables["re_artifacts"])
	if err != nil {
		return nil, fmt.Errorf("restore re_artifacts: %w", err)
	}
	warnings = append(warnings, artWarnings...)

	analysisMap, err := restoreArchiveREAnalysisRecords(tx, taskID, snapshot.Tables["re_analysis_records"], artMap)
	if err != nil {
		return nil, fmt.Errorf("restore re_analysis_records: %w", err)
	}
	symbolMap, err := restoreArchiveRESymbols(tx, snapshot.Tables["re_symbols"], artMap, analysisMap)
	if err != nil {
		return nil, fmt.Errorf("restore re_symbols: %w", err)
	}

	// 2. Restore A01 Finding children: finding_artifact_bindings & finding_retests.
	if w, err := restoreFindingArtifactBindings(tx, snapshot.Tables["finding_artifact_bindings"], artMap); err != nil {
		return nil, fmt.Errorf("restore finding_artifact_bindings: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	if w, err := restoreFindingRetests(tx, snapshot.Tables["finding_retests"]); err != nil {
		return nil, fmt.Errorf("restore finding_retests: %w", err)
	} else {
		warnings = append(warnings, w...)
	}

	// 3. Restore auxiliary task tables.
	for _, tbl := range []string{"coverage_ledger", "coverage_ledger_history", "task_intercept_rules"} {
		if rawRowCount(snapshot.Tables[tbl]) == 0 {
			continue
		}
		if err := insertArchiveV4DirectRows(tx, tbl, snapshot.Tables[tbl]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", tbl, err)
		}
	}

	// 4. Restore task_artifacts & RE task-owned tables in FK dependency order.
	if w, err := restoreRETaskArtifacts(tx, snapshot.Tables["task_artifacts"], artMap); err != nil {
		return nil, fmt.Errorf("restore task_artifacts: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	if w, err := restoreRERemappedRows(tx, "re_annotations", snapshot.Tables["re_annotations"], artMap, symbolMap, nil, true, false); err != nil {
		return nil, fmt.Errorf("restore re_annotations: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	if w, err := restoreRERemappedRows(tx, "re_task_symbol_overrides", snapshot.Tables["re_task_symbol_overrides"], artMap, nil, analysisMap, true, false); err != nil {
		return nil, fmt.Errorf("restore re_task_symbol_overrides: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	if w, err := restoreRERemappedRows(tx, "re_idb_ops", snapshot.Tables["re_idb_ops"], artMap, symbolMap, nil, true, false); err != nil {
		return nil, fmt.Errorf("restore re_idb_ops: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	if w, err := restoreRERemappedRows(tx, "re_iocs", snapshot.Tables["re_iocs"], artMap, nil, nil, false, false); err != nil {
		return nil, fmt.Errorf("restore re_iocs: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	if w, err := restoreRERemappedRows(tx, "re_c2_commands", snapshot.Tables["re_c2_commands"], artMap, nil, nil, false, false); err != nil {
		return nil, fmt.Errorf("restore re_c2_commands: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	tables, sourceWarnings, err := recoverArchivedSourceIDs(tx, snapshot)
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, sourceWarnings...)
	if err := restoreREIntelSourcesTwoPass(tx, tables["re_intel_sources"]); err != nil {
		return nil, fmt.Errorf("restore re_intel_sources: %w", err)
	}
	for _, tbl := range []string{"re_intel_claims", "re_ti_lookups", "re_flow_graphs", "re_report_flow_graphs", "re_client_reports"} {
		if rawRowCount(tables[tbl]) == 0 {
			continue
		}
		if err := insertArchiveV4DirectRows(tx, tbl, tables[tbl]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", tbl, err)
		}
	}
	if w, err := restoreRERemappedRows(tx, "re_poc_media", snapshot.Tables["re_poc_media"], artMap, symbolMap, nil, false, false); err != nil {
		return nil, fmt.Errorf("restore re_poc_media: %w", err)
	} else {
		warnings = append(warnings, w...)
	}
	if w, err := restoreRERemappedRows(tx, "re_xrefs", snapshot.Tables["re_xrefs"], artMap, nil, analysisMap, true, true); err != nil {
		return nil, fmt.Errorf("restore re_xrefs: %w", err)
	} else {
		warnings = append(warnings, w...)
	}

	// Restore only reattaches rows to an existing archive stub in this DB.
	// Their IDs were already allocated. Never reset global sequences to MAX(id):
	// higher IDs can belong to other archives or in-flight transactions.
	return warnings, nil
}

func insertArchiveV4DirectRows(tx *sql.Tx, table string, raw json.RawMessage) error {
	p, ok := SchemaTablePolicyMap()[table]
	if !ok || p.MinArchiveVersion != 4 || p.ArchivePolicy != ArchiveSnapshotInline {
		return fmt.Errorf("archive v4 restore table %q is not allowed", table)
	}
	if rawRowCount(raw) == 0 {
		return nil
	}
	_, err := tx.Exec(`INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`,$1::json)`, string(raw))
	return err
}

func restoreArchiveREArtifacts(tx *sql.Tx, raw json.RawMessage) (map[int64]int64, []string, error) {
	idMap := map[int64]int64{}
	if rawRowCount(raw) == 0 {
		return idMap, nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	var warnings []string
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			continue
		}
		sha, _ := row["sha256"].(string)
		if sha == "" {
			continue
		}
		var existingID int64
		err := tx.QueryRow(`SELECT id FROM re_artifacts WHERE sha256=$1`, sha).Scan(&existingID)
		if err == nil {
			idMap[oldID] = existingID
			continue
		}
		if err != sql.ErrNoRows {
			return nil, nil, err
		}
		// Artifact absent on target DB: recreate while guarding deleted company_id.
		if cid, ok := jsonInt64(row["company_id"]); ok && cid > 0 && !rowExists(tx, "companies", cid) {
			row["company_id"] = nil
			warnings = append(warnings, fmt.Sprintf("re_artifact %s company %d deleted; restored without company association", sha[:minInt(12, len(sha))], cid))
		}
		enc, err := json.Marshal(row)
		if err != nil {
			return nil, nil, err
		}
		var insertedID int64
		err = tx.QueryRow(`
INSERT INTO re_artifacts(sha256, size, filename, format, arch, endianness, bits, hashes, metadata, address_map, company_id, created_at)
SELECT sha256, size, filename, format, arch, endianness, bits,
       COALESCE(hashes, '{}'::jsonb), COALESCE(metadata, '{}'::jsonb), COALESCE(address_map, '{}'::jsonb),
       company_id, COALESCE(created_at, now())
FROM json_populate_record(NULL::re_artifacts, $1::json)
RETURNING id`, string(enc)).Scan(&insertedID)
		if err != nil {
			return nil, nil, err
		}
		idMap[oldID] = insertedID
	}
	return idMap, warnings, nil
}

func restoreArchiveREAnalysisRecords(tx *sql.Tx, taskID int64, raw json.RawMessage, artMap map[int64]int64) (map[int64]int64, error) {
	idMap := map[int64]int64{}
	if rawRowCount(raw) == 0 {
		return idMap, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			continue
		}
		oldArtID, _ := jsonInt64(row["artifact_id"])
		newArtID, mapped := artMap[oldArtID]
		if !mapped {
			continue
		}
		// If identical record ID already exists for this artifact, reuse it directly.
		var existingArtID int64
		if err := tx.QueryRow(`SELECT artifact_id FROM re_analysis_records WHERE id=$1`, oldID).Scan(&existingArtID); err == nil && existingArtID == newArtID {
			idMap[oldID] = oldID
			continue
		}
		row["artifact_id"] = newArtID
		if tid, ok := jsonInt64(row["task_id"]); ok && tid > 0 && tid != taskID && !liveTaskExists(tx, tid) {
			row["task_id"] = nil
		}
		enc, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		var insertedID int64
		if err := tx.QueryRow(`
INSERT INTO re_analysis_records(task_id, artifact_id, provider, provider_version, analyst, sharing_notice, summary, created_at)
SELECT task_id, artifact_id, provider, provider_version, analyst, sharing_notice, COALESCE(summary, '{}'::jsonb), COALESCE(created_at, now())
FROM json_populate_record(NULL::re_analysis_records, $1::json)
RETURNING id`, string(enc)).Scan(&insertedID); err != nil {
			return nil, err
		}
		idMap[oldID] = insertedID
	}
	return idMap, nil
}

// Each field can come from a different run. An unmapped archive ID must not
// refer to an unrelated analysis that happens to have that ID at destination.
func remapSymbolRuns(row map[string]any, analysisMap map[int64]int64) {
	attrs, ok := row["attrs"].(map[string]any)
	if !ok {
		return
	}
	for _, key := range []string{pseudocodeRunKey, disasmRunKey} {
		if old := symbolRun(attrs, key); old != nil {
			if id := analysisMap[*old]; id > 0 {
				attrs[key] = id
				continue
			}
		}
		delete(attrs, key)
	}
}

func restoreArchiveRESymbols(tx *sql.Tx, raw json.RawMessage, artMap, analysisMap map[int64]int64) (map[int64]int64, error) {
	idMap := map[int64]int64{}
	if rawRowCount(raw) == 0 {
		return idMap, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			continue
		}
		oldArtID, _ := jsonInt64(row["artifact_id"])
		newArtID, mapped := artMap[oldArtID]
		if !mapped {
			continue
		}
		var existingArtID int64
		if err := tx.QueryRow(`SELECT artifact_id FROM re_symbols WHERE id=$1`, oldID).Scan(&existingArtID); err == nil && existingArtID == newArtID {
			idMap[oldID] = oldID
			continue
		}
		row["artifact_id"] = newArtID
		if oldAnID, ok := jsonInt64(row["analysis_id"]); ok && oldAnID > 0 {
			if newAnID, ok2 := analysisMap[oldAnID]; ok2 {
				row["analysis_id"] = newAnID
			} else {
				row["analysis_id"] = nil
			}
		}
		remapSymbolRuns(row, analysisMap)
		enc, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		var insertedID int64
		if err := tx.QueryRow(`
INSERT INTO re_symbols(artifact_id, analysis_id, kind, name, demangled_name, section, va, rva, file_offset, size, pseudocode, disasm, signature, confidence, source, attrs, created_at)
SELECT artifact_id, analysis_id, kind, name, demangled_name, section, va, rva, file_offset, size, pseudocode, disasm, signature, confidence, source, COALESCE(attrs, '{}'::jsonb), COALESCE(created_at, now())
FROM json_populate_record(NULL::re_symbols, $1::json)
RETURNING id`, string(enc)).Scan(&insertedID); err != nil {
			return nil, err
		}
		idMap[oldID] = insertedID
	}
	return idMap, nil
}

func restoreFindingArtifactBindings(tx *sql.Tx, raw json.RawMessage, artMap map[int64]int64) ([]string, error) {
	if rawRowCount(raw) == 0 {
		return nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	var kept []map[string]any
	var warnings []string
	for _, row := range rows {
		oldArtID, _ := jsonInt64(row["artifact_id"])
		newArtID, ok := artMap[oldArtID]
		if !ok {
			if rowExistsInTable(tx, "re_artifacts", oldArtID) {
				newArtID = oldArtID
			} else {
				warnings = append(warnings, fmt.Sprintf("finding_artifact_binding skipped: artifact %d not available", oldArtID))
				continue
			}
		}
		row["artifact_id"] = newArtID
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	enc, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	return warnings, insertArchiveV4DirectRows(tx, "finding_artifact_bindings", enc)
}

func restoreFindingRetests(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	if rawRowCount(raw) == 0 {
		return nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	var warnings []string
	for _, row := range rows {
		if cid, ok := jsonInt64(row["conversation_id"]); ok && cid > 0 && !rowExistsInTable(tx, "conversations", cid) {
			row["conversation_id"] = nil
			warnings = append(warnings, fmt.Sprintf("finding retest conversation %d no longer exists; restored without conversation link", cid))
		}
	}
	enc, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	return warnings, insertArchiveV4DirectRows(tx, "finding_retests", enc)
}

func restoreRETaskArtifacts(tx *sql.Tx, raw json.RawMessage, artMap map[int64]int64) ([]string, error) {
	if rawRowCount(raw) == 0 {
		return nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	var kept []map[string]any
	var warnings []string
	for _, row := range rows {
		oldArtID, _ := jsonInt64(row["artifact_id"])
		newArtID, ok := artMap[oldArtID]
		if !ok {
			if rowExistsInTable(tx, "re_artifacts", oldArtID) {
				newArtID = oldArtID
			} else {
				warnings = append(warnings, fmt.Sprintf("task_artifacts link skipped: artifact %d not available", oldArtID))
				continue
			}
		}
		row["artifact_id"] = newArtID
		if pID, ok := jsonInt64(row["parent_artifact_id"]); ok && pID > 0 {
			if newPID, ok2 := artMap[pID]; ok2 {
				row["parent_artifact_id"] = newPID
			} else if rowExistsInTable(tx, "re_artifacts", pID) {
				row["parent_artifact_id"] = pID
			} else {
				row["parent_artifact_id"] = nil
			}
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	enc, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	return warnings, insertArchiveV4DirectRows(tx, "task_artifacts", enc)
}

func restoreRERemappedRows(
	tx *sql.Tx,
	table string,
	raw json.RawMessage,
	artMap, symbolMap, analysisMap map[int64]int64,
	requireArtifact, remapAnalysis bool,
) ([]string, error) {
	if rawRowCount(raw) == 0 {
		return nil, nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	var kept []map[string]any
	var warnings []string
	for _, row := range rows {
		if oldArtID, ok := jsonInt64(row["artifact_id"]); ok && oldArtID > 0 {
			if newArtID, ok2 := artMap[oldArtID]; ok2 {
				row["artifact_id"] = newArtID
			} else if rowExistsInTable(tx, "re_artifacts", oldArtID) {
				row["artifact_id"] = oldArtID
			} else if requireArtifact {
				warnings = append(warnings, fmt.Sprintf("%s row skipped: artifact %d not available", table, oldArtID))
				continue
			} else {
				row["artifact_id"] = nil
			}
		} else if requireArtifact {
			warnings = append(warnings, fmt.Sprintf("%s row skipped: missing artifact_id", table))
			continue
		}
		if symbolMap != nil {
			if oldSymID, ok := jsonInt64(row["symbol_id"]); ok && oldSymID > 0 {
				if newSymID, ok2 := symbolMap[oldSymID]; ok2 {
					row["symbol_id"] = newSymID
				} else if rowExistsInTable(tx, "re_symbols", oldSymID) {
					row["symbol_id"] = oldSymID
				} else {
					row["symbol_id"] = nil
					warnings = append(warnings, fmt.Sprintf("%s symbol_id %d not found; cleared on restore", table, oldSymID))
				}
			}
		}
		if remapAnalysis {
			if oldAnID, ok := jsonInt64(row["analysis_id"]); ok && oldAnID > 0 {
				if newAnID, ok2 := analysisMap[oldAnID]; ok2 {
					row["analysis_id"] = newAnID
				} else if rowExistsInTable(tx, "re_analysis_records", oldAnID) {
					row["analysis_id"] = oldAnID
				} else {
					row["analysis_id"] = nil
				}
			}
		}
		if table == "re_task_symbol_overrides" {
			remapSymbolRuns(row, analysisMap)
			if row["attrs"] == nil {
				row["attrs"] = map[string]any{}
			}
			if _, ok := jsonInt64(row["id"]); !ok {
				var nextID int64
				if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('re_task_symbol_overrides', 'id'))`).Scan(&nextID); err != nil {
					return warnings, fmt.Errorf("allocate re_task_symbol_overrides.id: %w", err)
				}
				row["id"] = nextID
			}
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	enc, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	if err := insertArchiveV4DirectRows(tx, table, enc); err != nil {
		return warnings, err
	}
	if table == "re_task_symbol_overrides" {
		_, _ = tx.Exec(`SELECT setval(pg_get_serial_sequence('re_task_symbol_overrides', 'id'), COALESCE((SELECT MAX(id) FROM re_task_symbol_overrides), 1), true)`)
	}
	return warnings, nil
}

// restoreREIntelSourcesTwoPass restores re_intel_sources preserving exact IDs
// and arbitrary self-FK cited_source_id chains without ordering failures.
func restoreREIntelSourcesTwoPass(tx *sql.Tx, raw json.RawMessage) error {
	if rawRowCount(raw) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	type citedLink struct {
		id      int64
		citedID int64
	}
	var links []citedLink
	for _, row := range rows {
		id, _ := jsonInt64(row["id"])
		if cid, ok := jsonInt64(row["cited_source_id"]); ok && cid > 0 {
			links = append(links, citedLink{id: id, citedID: cid})
			row["cited_source_id"] = nil
		}
		if row["source_type"] == nil {
			row["source_type"] = "other"
		}
	}
	enc, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err := insertArchiveV4DirectRows(tx, "re_intel_sources", enc); err != nil {
		return err
	}
	for _, lk := range links {
		if _, err := tx.Exec(`UPDATE re_intel_sources SET cited_source_id=$2 WHERE id=$1`, lk.id, lk.citedID); err != nil {
			return err
		}
	}
	return nil
}

func rowExistsInTable(tx *sql.Tx, table string, id int64) bool {
	switch table {
	case "re_artifacts", "re_symbols", "re_analysis_records", "conversations":
	default:
		return false
	}
	var exists bool
	_ = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id).Scan(&exists)
	return exists
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
