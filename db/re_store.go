package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/re"
)

var (
	ErrREArtifactNotFound = errors.New("RE artifact not found or not authorized for this task")
	ErrRESymbolNotFound   = errors.New("RE symbol not found")
	ErrREArtifactParent   = errors.New("parent_artifact_id must identify another artifact in this task and cannot create a cycle")
)

func uint64PtrToNullInt64(v *uint64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}

func nullInt64ToUint64Ptr(n sql.NullInt64) *uint64 {
	if !n.Valid {
		return nil
	}
	u := uint64(n.Int64)
	return &u
}

// UpsertREArtifact persists an inspected artifact (content-addressed by SHA-256),
// its initial native symbols (when newly inserted), and optionally links it to taskID.
func (d *DB) UpsertREArtifact(res *re.InspectionResult, taskID int64, role, provenance string, companyID *int64) (*re.Artifact, error) {
	return d.UpsertREArtifactWithParent(res, taskID, role, provenance, companyID, 0)
}

// UpsertREArtifactWithParent keeps the first nonempty filename and parser
// snapshot per SHA. Role and lineage belong to the task. The initial task
// provenance is preserved when a later upload changes the role.
func (d *DB) UpsertREArtifactWithParent(res *re.InspectionResult, taskID int64, role, provenance string, companyID *int64, parentID int64) (*re.Artifact, error) {
	if parentID < 0 || (parentID > 0 && taskID <= 0) {
		return nil, ErrREArtifactParent
	}
	if d == nil || res == nil {
		return nil, errors.New("nil DB or inspection result")
	}
	hashesJSON, _ := json.Marshal(res.Artifact.Hashes)
	metaJSON, _ := json.Marshal(res.Artifact.Metadata)
	amJSON, _ := json.Marshal(res.AddressMap)
	if role == "" {
		role = "primary"
	}
	if provenance == "" {
		provenance = "operator_upload"
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	input := res.Artifact
	var art re.Artifact
	err = tx.QueryRow(`
INSERT INTO re_artifacts(sha256, size, filename, format, arch, endianness, bits, hashes, metadata, address_map, company_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT (sha256) DO UPDATE SET
    filename = CASE WHEN re_artifacts.filename = '' THEN EXCLUDED.filename ELSE re_artifacts.filename END,
    company_id = COALESCE(re_artifacts.company_id, EXCLUDED.company_id)
RETURNING id, sha256, size, filename, format, arch, endianness, bits, hashes, metadata, company_id, created_at`,
		input.SHA256, input.Size, utf8Clean(input.Filename), input.Format, input.Arch, input.Endianness, input.Bits,
		string(hashesJSON), string(metaJSON), string(amJSON), companyID,
	).Scan(&art.ID, &art.SHA256, &art.Size, &art.Filename, &art.Format, &art.Arch, &art.Endianness,
		&art.Bits, &hashesJSON, &metaJSON, &art.CompanyID, &art.CreatedAt)
	if err != nil {
		return nil, err
	}
	art.ArtifactKey = re.ArtifactKey(art.SHA256)
	if err := json.Unmarshal(hashesJSON, &art.Hashes); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(metaJSON, &art.Metadata); err != nil {
		return nil, err
	}
	if taskID > 0 {
		if err := linkTaskArtifact(tx, taskID, &art, role, provenance, parentID); err != nil {
			return nil, err
		}
	}

	// A later analysis can promote every native symbol. Its analysis_id no
	// longer identifies it as a native seed, but the symbol is still present.
	var hasSymbols bool
	if len(res.Symbols) > 0 {
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM re_symbols WHERE artifact_id=$1)`, art.ID).Scan(&hasSymbols); err != nil {
			return nil, err
		}
	}
	if !hasSymbols && len(res.Symbols) > 0 {
		for _, sym := range mergeNewFunctionSymbols(res.Symbols, 0, "go-native") {
			stampNewSymbolProvenance(&sym, 0, "go-native")
			attrsJSON := marshalSymbolAttrs(sym.Attrs)
			_, err := tx.Exec(`
INSERT INTO re_symbols(artifact_id, kind, name, demangled_name, section, va, rva, file_offset, size, pseudocode, disasm, signature, confidence, source, attrs)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
				art.ID, sym.Kind, utf8Clean(sym.Name), utf8Clean(sym.DemangledName), utf8Clean(sym.Section),
				uint64PtrToNullInt64(sym.VA), uint64PtrToNullInt64(sym.RVA), uint64PtrToNullInt64(sym.FileOffset),
				int64(sym.Size), utf8Clean(sym.Pseudocode), utf8Clean(sym.Disasm), utf8Clean(sym.Signature),
				nzDefault(sym.Confidence, re.ConfidenceObserved), nzDefault(sym.Source, "go-native"), attrsJSON,
			)
			if err != nil {
				return nil, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	d.inventoryChanged(0)
	return &art, nil
}

// Lock the lineage writer before walking ancestors. A task can have many
// concurrent imports, including two attempts to parent A to B and B to A.
func validateArtifactParent(tx *sql.Tx, taskID, childID, parentID int64) error {
	if parentID <= 0 || taskID <= 0 || parentID == childID {
		return ErrREArtifactParent
	}
	var id int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR NO KEY UPDATE`, taskID).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrREArtifactParent
		}
		return err
	}
	err := tx.QueryRow(`SELECT artifact_id FROM task_artifacts WHERE task_id=$1 AND artifact_id=$2 FOR KEY SHARE`, taskID, parentID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrREArtifactParent
	}
	if err != nil {
		return err
	}
	var cycle bool
	err = tx.QueryRow(`WITH RECURSIVE ancestors(id) AS (
    SELECT $2::bigint UNION
    SELECT t.parent_artifact_id FROM task_artifacts t JOIN ancestors a ON t.artifact_id=a.id
    WHERE t.task_id=$1 AND t.parent_artifact_id IS NOT NULL
) SELECT EXISTS(SELECT 1 FROM ancestors WHERE id=$3)`, taskID, parentID, childID).Scan(&cycle)
	if err != nil {
		return err
	}
	if cycle {
		return ErrREArtifactParent
	}
	return nil
}

func linkTaskArtifact(tx *sql.Tx, taskID int64, art *re.Artifact, role, provenance string, parentID int64) error {
	if parentID != 0 {
		if err := validateArtifactParent(tx, taskID, art.ID, parentID); err != nil {
			return err
		}
	}
	err := tx.QueryRow(`
INSERT INTO task_artifacts(task_id, artifact_id, role, provenance, parent_artifact_id)
SELECT $1, id, $3, $4, NULLIF($5::bigint, 0) FROM re_artifacts WHERE id=$2
ON CONFLICT (task_id, artifact_id) DO UPDATE SET
    role=EXCLUDED.role,
    parent_artifact_id=COALESCE(EXCLUDED.parent_artifact_id, task_artifacts.parent_artifact_id)
RETURNING role, provenance, parent_artifact_id`,
		taskID, art.ID, role, utf8Clean(provenance), parentID).Scan(&art.Role, &art.Provenance, &art.ParentArtifact)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrREArtifactNotFound
	}
	return err
}

// SetTaskArtifactParent records an edge between existing links in this task.
func (d *DB) SetTaskArtifactParent(taskID, artifactID, parentArtifactID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := validateArtifactParent(tx, taskID, artifactID, parentArtifactID); err != nil {
		return err
	}
	result, err := tx.Exec(`UPDATE task_artifacts SET parent_artifact_id=$3 WHERE task_id=$1 AND artifact_id=$2`, taskID, artifactID, parentArtifactID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrREArtifactNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.inventoryChanged(taskID)
	return nil
}

func (d *DB) AttachTaskArtifact(taskID, artifactID int64, role, provenance string) error {
	return d.AttachTaskArtifactWithParent(taskID, artifactID, role, provenance, 0)
}

func (d *DB) AttachTaskArtifactWithParent(taskID, artifactID int64, role, provenance string, parentID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := linkTaskArtifact(tx, taskID, &re.Artifact{ID: artifactID}, nzDefault(role, "primary"), nzDefault(provenance, "operator_attached"), parentID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.inventoryChanged(taskID)
	return nil
}

// ListTaskArtifacts returns all artifacts authorized for taskID.
func (d *DB) ListTaskArtifacts(taskID int64) ([]re.Artifact, error) {
	rows, err := d.Query(`
SELECT a.id, a.sha256, a.size, a.filename, a.format, a.arch, a.endianness, a.bits,
       a.hashes, a.metadata, a.company_id, a.created_at, ta.role, ta.provenance, ta.parent_artifact_id
FROM task_artifacts ta
JOIN re_artifacts a ON a.id = ta.artifact_id
WHERE ta.task_id = $1
ORDER BY ta.created_at ASC, a.id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []re.Artifact{}
	for rows.Next() {
		var (
			a                  re.Artifact
			hashesRaw, metaRaw []byte
		)
		if err := rows.Scan(&a.ID, &a.SHA256, &a.Size, &a.Filename, &a.Format, &a.Arch, &a.Endianness, &a.Bits,
			&hashesRaw, &metaRaw, &a.CompanyID, &a.CreatedAt, &a.Role, &a.Provenance, &a.ParentArtifact); err != nil {
			return nil, err
		}
		a.ArtifactKey = re.ArtifactKey(a.SHA256)
		_ = json.Unmarshal(hashesRaw, &a.Hashes)
		_ = json.Unmarshal(metaRaw, &a.Metadata)
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetTaskArtifact fetches one artifact and its AddressMap only if attached to taskID
// (enforcing strict per-task artifact capability boundaries per Proposal §§1, 8, 9).
func (d *DB) GetTaskArtifact(taskID, artifactID int64) (*re.Artifact, *re.AddressMap, error) {
	var (
		a                         re.Artifact
		hashesRaw, metaRaw, amRaw []byte
	)
	err := d.QueryRow(`
SELECT a.id, a.sha256, a.size, a.filename, a.format, a.arch, a.endianness, a.bits,
       a.hashes, a.metadata, a.address_map, a.company_id, a.created_at, ta.role, ta.provenance, ta.parent_artifact_id
FROM task_artifacts ta
JOIN re_artifacts a ON a.id = ta.artifact_id
WHERE ta.task_id = $1 AND ta.artifact_id = $2`, taskID, artifactID).Scan(
		&a.ID, &a.SHA256, &a.Size, &a.Filename, &a.Format, &a.Arch, &a.Endianness, &a.Bits,
		&hashesRaw, &metaRaw, &amRaw, &a.CompanyID, &a.CreatedAt, &a.Role, &a.Provenance, &a.ParentArtifact,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrREArtifactNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	a.ArtifactKey = re.ArtifactKey(a.SHA256)
	_ = json.Unmarshal(hashesRaw, &a.Hashes)
	_ = json.Unmarshal(metaRaw, &a.Metadata)
	var am re.AddressMap
	_ = json.Unmarshal(amRaw, &am)
	return &a, &am, nil
}

// Merge functions before an INSERT. Never fold data symbols or unknown VAs.
// Only allocate a new slice if this batch actually contains duplicates.
func mergeNewFunctionSymbols(symbols []re.Symbol, analysisID int64, provider string) []re.Symbol {
	byVA := make(map[uint64]int)
	var out []re.Symbol
	for i, sym := range symbols {
		if sym.VA != nil && nzDefault(sym.Kind, "function") == "function" {
			if idx, ok := byVA[*sym.VA]; ok {
				if out == nil {
					out = append(make([]re.Symbol, 0, len(symbols)), symbols[:i]...)
				}
				base := out[idx]
				stampNewSymbolProvenance(&base, analysisID, provider)
				out[idx] = mergeSharedSymbol(base, sym, analysisID, provider)
				continue
			}
			idx := i
			if out != nil {
				idx = len(out)
			}
			byVA[*sym.VA] = idx
		}
		if out != nil {
			out = append(out, sym)
		}
	}
	if out == nil {
		return symbols
	}
	return out
}

// InsertREAnalysisBundle records a static analysis or sandbox import run along with
// all extracted symbols and cross-references in a single transaction.
func (d *DB) InsertREAnalysisBundle(taskID, artifactID int64, analyst string, bundle *re.ImportedAnalysisBundle) (*re.AnalysisRecord, error) {
	if _, _, err := d.GetTaskArtifact(taskID, artifactID); err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Serialize imports even if there is no symbol row to lock yet.
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM re_artifacts WHERE id=$1 FOR NO KEY UPDATE`, artifactID).Scan(&lockedID); err != nil {
		return nil, err
	}

	sumJSON, _ := json.Marshal(bundle.Summary)
	if len(sumJSON) == 0 || string(sumJSON) == "null" {
		sumJSON = []byte("{}")
	}
	rec := &re.AnalysisRecord{
		TaskID:          taskID,
		ArtifactID:      artifactID,
		Provider:        bundle.Provider,
		ProviderVersion: bundle.ProviderVersion,
		Analyst:         analyst,
		SharingNotice:   bundle.SharingNotice,
		Summary:         bundle.Summary,
	}
	if err := tx.QueryRow(`
INSERT INTO re_analysis_records(task_id, artifact_id, provider, provider_version, analyst, sharing_notice, summary)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, created_at`,
		taskID, artifactID, utf8Clean(rec.Provider), utf8Clean(rec.ProviderVersion),
		utf8Clean(rec.Analyst), utf8Clean(rec.SharingNotice), string(sumJSON),
	).Scan(&rec.ID, &rec.CreatedAt); err != nil {
		return nil, err
	}

	// Map existing function & pre-IDA unwind_function VAs for this artifact so whole-binary or
	// hydrated IDA/Ghidra runs promote stubs in place instead of creating duplicate VA rows.
	existingByVA := make(map[uint64]int64)
	fnRows, fnErr := tx.Query(`
SELECT id, va FROM re_symbols
WHERE artifact_id = $1 AND kind IN ('function', 'unwind_function') AND va IS NOT NULL
ORDER BY CASE WHEN kind = 'function' THEN 0 ELSE 1 END, id ASC`, artifactID)
	if fnErr != nil {
		return nil, fnErr
	}
	for fnRows.Next() {
		var sid, sva int64
		if err := fnRows.Scan(&sid, &sva); err != nil {
			fnRows.Close()
			return nil, err
		}
		if _, seen := existingByVA[uint64(sva)]; !seen {
			existingByVA[uint64(sva)] = sid
		}
	}
	if err := fnRows.Err(); err != nil {
		return nil, err
	}
	if err := fnRows.Close(); err != nil {
		return nil, err
	}

	// Load only existing rows that collide by VA with incoming function symbols so
	// provenance, analysis_id, confidence, and provider attrs merge cleanly without
	// scanning unrelated pseudocode bodies on large artifacts.
	collidingIDs := make([]int64, 0)
	seenCollide := make(map[int64]bool)
	for _, sym := range bundle.Symbols {
		kind := nzDefault(sym.Kind, "function")
		if kind == "function" && sym.VA != nil {
			if existID, ok := existingByVA[*sym.VA]; ok && !seenCollide[existID] {
				seenCollide[existID] = true
				collidingIDs = append(collidingIDs, existID)
			}
		}
	}
	existingRows := make(map[int64]re.Symbol, len(collidingIDs))
	if len(collidingIDs) > 0 {
		erows, eErr := tx.Query(`
SELECT id, artifact_id, analysis_id, kind, name, demangled_name, section, va, rva, file_offset, size,
       pseudocode, disasm, signature, confidence, source, attrs
FROM re_symbols
WHERE id = ANY($1)
FOR UPDATE`, collidingIDs)
		if eErr != nil {
			return nil, eErr
		}
		for erows.Next() {
			s, sErr := scanRESymbol(erows)
			if sErr != nil {
				_ = erows.Close()
				return nil, sErr
			}
			existingRows[s.ID] = s
		}
		if err := erows.Err(); err != nil {
			_ = erows.Close()
			return nil, err
		}
		_ = erows.Close()
	}

	var toInsert []re.Symbol
	for _, sym := range mergeNewFunctionSymbols(bundle.Symbols, rec.ID, rec.Provider) {
		kind := nzDefault(sym.Kind, "function")
		if kind == "function" && sym.VA != nil {
			if existID, ok := existingByVA[*sym.VA]; ok {
				if baseRow, found := existingRows[existID]; found {
					merged := mergeSharedSymbol(baseRow, sym, rec.ID, rec.Provider)
					if _, err := tx.Exec(`
UPDATE re_symbols SET
    analysis_id    = $1,
    kind           = $2,
    name           = $3,
    demangled_name = $4,
    section        = $5,
    rva            = $6,
    file_offset    = $7,
    size           = $8,
    pseudocode     = $9,
    disasm         = $10,
    signature      = $11,
    confidence     = $12,
    source         = $13,
    attrs          = $14
WHERE id = $15`,
						merged.AnalysisID, utf8Clean(merged.Kind), utf8Clean(merged.Name), utf8Clean(merged.DemangledName),
						utf8Clean(merged.Section), uint64PtrToNullInt64(merged.RVA), uint64PtrToNullInt64(merged.FileOffset),
						int64(merged.Size), utf8Clean(merged.Pseudocode), utf8Clean(merged.Disasm), utf8Clean(merged.Signature),
						nzDefault(merged.Confidence, re.ConfidenceObserved), utf8Clean(nzDefault(merged.Source, rec.Provider)),
						marshalSymbolAttrs(merged.Attrs), existID,
					); err != nil {
						return nil, err
					}
					existingRows[existID] = merged
					continue
				}
			}
		}
		stampNewSymbolProvenance(&sym, rec.ID, rec.Provider)
		toInsert = append(toInsert, sym)
	}

	// Multi-row batched INSERT for new symbols (500 rows per statement -> <0.5s for 37k symbols)
	const symBatchSize = 500
	for start := 0; start < len(toInsert); start += symBatchSize {
		end := start + symBatchSize
		if end > len(toInsert) {
			end = len(toInsert)
		}
		chunk := toInsert[start:end]
		var sb strings.Builder
		sb.WriteString(`INSERT INTO re_symbols(artifact_id, analysis_id, kind, name, demangled_name, section, va, rva, file_offset, size, pseudocode, disasm, signature, confidence, source, attrs) VALUES `)
		args := make([]any, 0, len(chunk)*16)
		for i, sym := range chunk {
			if i > 0 {
				sb.WriteByte(',')
			}
			base := i * 16
			fmt.Fprintf(&sb, "($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d)",
				base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8,
				base+9, base+10, base+11, base+12, base+13, base+14, base+15, base+16)
			args = append(args,
				artifactID, rec.ID, nzDefault(sym.Kind, "function"), utf8Clean(sym.Name), utf8Clean(sym.DemangledName),
				utf8Clean(sym.Section), uint64PtrToNullInt64(sym.VA), uint64PtrToNullInt64(sym.RVA), uint64PtrToNullInt64(sym.FileOffset),
				int64(sym.Size), utf8Clean(sym.Pseudocode), utf8Clean(sym.Disasm), utf8Clean(sym.Signature),
				nzDefault(sym.Confidence, re.ConfidenceObserved), utf8Clean(nzDefault(sym.Source, rec.Provider)), marshalSymbolAttrs(sym.Attrs),
			)
		}
		if _, err := tx.Exec(sb.String(), args...); err != nil {
			return nil, err
		}
	}

	// Prune any leftover pre-IDA unwind_function stubs superseded by a real function at the same VA.
	_, _ = tx.Exec(`
DELETE FROM re_symbols u
WHERE u.artifact_id = $1 AND u.kind = 'unwind_function' AND u.va IS NOT NULL
  AND EXISTS (
      SELECT 1 FROM re_symbols f
      WHERE f.artifact_id = $1 AND f.kind = 'function' AND f.va = u.va
  )`, artifactID)

	if err := insertREXrefsTx(tx, artifactID, rec.ID, nil, rec.Provider, bundle.Scope, bundle.Xrefs); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	d.inventoryChanged(0)
	return rec, nil
}

// insertREXrefsTx deduplicates and inserts cross-references within tx.
// When scopeTaskID == nil, xrefs belong to the shared artifact-level baseline (task_id IS NULL)
// and scoped DELETEs only touch rows with task_id IS NULL.
// When scopeTaskID != nil, xrefs are strictly isolated to that task (task_id = *scopeTaskID)
// so sibling tasks sharing the same binary SHA-256 never see or delete each other's imported edges.
func insertREXrefsTx(tx *sql.Tx, artifactID, analysisID int64, scopeTaskID *int64, provider, scope string, rawXrefs []re.Xref) error {
	type xrefKey struct {
		hasFrom bool
		fromVA  uint64
		hasTo   bool
		toVA    uint64
		kind    string
		toSym   string
	}
	dedupXrefs := make([]re.Xref, 0, len(rawXrefs))
	seenXrefs := make(map[xrefKey]struct{}, len(rawXrefs))
	sliceFromVAs := make(map[int64]struct{})
	for _, xr := range rawXrefs {
		k := xrefKey{
			kind:  nzDefault(xr.Kind, "call"),
			toSym: utf8Clean(xr.ToSymbol),
		}
		if xr.FromVA != nil {
			k.hasFrom = true
			k.fromVA = *xr.FromVA
			sliceFromVAs[int64(*xr.FromVA)] = struct{}{}
		}
		if xr.ToVA != nil {
			k.hasTo = true
			k.toVA = *xr.ToVA
		}
		if _, dup := seenXrefs[k]; dup {
			continue
		}
		seenXrefs[k] = struct{}{}
		dedupXrefs = append(dedupXrefs, xr)
	}

	var taskIDArg any
	taskClause := func(argIdx int) (string, bool) {
		if scopeTaskID == nil || *scopeTaskID <= 0 {
			return "task_id IS NULL", false
		}
		return fmt.Sprintf("task_id = $%d", argIdx), true
	}
	if scopeTaskID != nil && *scopeTaskID > 0 {
		taskIDArg = *scopeTaskID
	}

	isFullScope := strings.EqualFold(strings.TrimSpace(scope), "full")
	if provider != "" && (isFullScope || len(dedupXrefs) > 0) {
		if isFullScope {
			args := []any{artifactID, provider, provider + ":%"}
			tc, needsArg := taskClause(len(args) + 1)
			if needsArg {
				args = append(args, taskIDArg)
			}
			if _, err := tx.Exec(`DELETE FROM re_xrefs WHERE artifact_id = $1 AND (source = $2 OR source LIKE $3) AND `+tc, args...); err != nil {
				return err
			}
		} else {
			if len(sliceFromVAs) > 0 {
				vas := make([]int64, 0, len(sliceFromVAs))
				for v := range sliceFromVAs {
					vas = append(vas, v)
				}
				const vaBatch = 500
				for s := 0; s < len(vas); s += vaBatch {
					e := min(s+vaBatch, len(vas))
					part := vas[s:e]
					var dsb strings.Builder
					dargs := make([]any, 0, len(part)+4)
					dargs = append(dargs, artifactID, provider, provider+":%")
					tc, needsArg := taskClause(len(dargs) + 1)
					if needsArg {
						dargs = append(dargs, taskIDArg)
					}
					dsb.WriteString(`DELETE FROM re_xrefs WHERE artifact_id = $1 AND (source = $2 OR source LIKE $3) AND ` + tc + ` AND from_va IN (`)
					for i, v := range part {
						if i > 0 {
							dsb.WriteByte(',')
						}
						fmt.Fprintf(&dsb, "$%d", len(dargs)+1)
						dargs = append(dargs, v)
					}
					dsb.WriteByte(')')
					if _, err := tx.Exec(dsb.String(), dargs...); err != nil {
						return err
					}
				}
			}
			for _, xr := range dedupXrefs {
				if xr.FromVA != nil {
					continue
				}
				dargs := []any{
					artifactID, provider, provider + ":%",
					nzDefault(xr.Kind, "call"), utf8Clean(xr.ToSymbol), uint64PtrToNullInt64(xr.ToVA),
				}
				tc, needsArg := taskClause(len(dargs) + 1)
				if needsArg {
					dargs = append(dargs, taskIDArg)
				}
				_, _ = tx.Exec(`
DELETE FROM re_xrefs
WHERE artifact_id = $1 AND (source = $2 OR source LIKE $3)
  AND from_va IS NULL AND kind = $4 AND to_symbol = $5 AND (to_va IS NOT DISTINCT FROM $6)
  AND `+tc, dargs...)
			}
		}
	} else if len(dedupXrefs) > 0 && scopeTaskID != nil && *scopeTaskID > 0 {
		// Re-importing with empty provider: still deduplicate exact task-scoped edges.
		for _, xr := range dedupXrefs {
			_, _ = tx.Exec(`
DELETE FROM re_xrefs
WHERE artifact_id = $1 AND task_id = $2
  AND (from_va IS NOT DISTINCT FROM $3) AND (to_va IS NOT DISTINCT FROM $4)
  AND kind = $5 AND to_symbol = $6`,
				artifactID, *scopeTaskID,
				uint64PtrToNullInt64(xr.FromVA), uint64PtrToNullInt64(xr.ToVA),
				nzDefault(xr.Kind, "call"), utf8Clean(xr.ToSymbol))
		}
	}

	const xrefBatchSize = 1000
	for start := 0; start < len(dedupXrefs); start += xrefBatchSize {
		end := start + xrefBatchSize
		if end > len(dedupXrefs) {
			end = len(dedupXrefs)
		}
		chunk := dedupXrefs[start:end]
		var sb strings.Builder
		sb.WriteString(`INSERT INTO re_xrefs(artifact_id, task_id, analysis_id, from_symbol, from_va, to_symbol, to_va, kind, resolution, source) VALUES `)
		args := make([]any, 0, len(chunk)*10)
		for i, xr := range chunk {
			if i > 0 {
				sb.WriteByte(',')
			}
			base := i * 10
			fmt.Fprintf(&sb, "($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d)",
				base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8, base+9, base+10)
			args = append(args,
				artifactID, taskIDArg, analysisID, utf8Clean(xr.FromSymbol), uint64PtrToNullInt64(xr.FromVA),
				utf8Clean(xr.ToSymbol), uint64PtrToNullInt64(xr.ToVA), nzDefault(xr.Kind, "call"),
				nzDefault(xr.Resolution, re.ConfidenceObserved), utf8Clean(nzDefault(xr.Source, provider)),
			)
		}
		if _, err := tx.Exec(sb.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

// InsertRETaskAnalysisBundle records a manual/external analysis import strictly scoped to
// taskID so analyst-supplied symbol names, signatures, disasm, and pseudocode are written
// into re_task_symbol_overrides rather than the shared artifact-level re_symbols table.
// Sibling tasks sharing the same binary SHA-256 remain isolated from each other's imports.
func (d *DB) InsertRETaskAnalysisBundle(taskID, artifactID int64, analyst string, bundle *re.ImportedAnalysisBundle) (*re.AnalysisRecord, error) {
	if _, _, err := d.GetTaskArtifact(taskID, artifactID); err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	sumJSON, _ := json.Marshal(bundle.Summary)
	if len(sumJSON) == 0 || string(sumJSON) == "null" {
		sumJSON = []byte("{}")
	}
	rec := &re.AnalysisRecord{
		TaskID:          taskID,
		ArtifactID:      artifactID,
		Provider:        bundle.Provider,
		ProviderVersion: bundle.ProviderVersion,
		Analyst:         analyst,
		SharingNotice:   bundle.SharingNotice,
		Summary:         bundle.Summary,
	}
	if err := tx.QueryRow(`
INSERT INTO re_analysis_records(task_id, artifact_id, provider, provider_version, analyst, sharing_notice, summary)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, created_at`,
		taskID, artifactID, utf8Clean(rec.Provider), utf8Clean(rec.ProviderVersion),
		utf8Clean(rec.Analyst), utf8Clean(rec.SharingNotice), string(sumJSON),
	).Scan(&rec.ID, &rec.CreatedAt); err != nil {
		return nil, err
	}

	// Resolve competing names within the import before applying task overrides.
	for _, sym := range mergeNewFunctionSymbols(bundle.Symbols, rec.ID, rec.Provider) {
		if sym.VA == nil {
			continue
		}
		symCopy := sym
		// Only the record created by this transaction owns the imported fields.
		symCopy.AnalysisID = &rec.ID
		if strings.TrimSpace(symCopy.Kind) == "" {
			symCopy.Kind = "function"
		}
		if strings.TrimSpace(symCopy.Confidence) == "" {
			symCopy.Confidence = re.ConfidenceObserved
		}
		if err := upsertTaskSymbolOverrideTx(tx, taskID, artifactID, symCopy, rec.Provider); err != nil {
			return nil, err
		}
	}

	if err := insertREXrefsTx(tx, artifactID, rec.ID, &taskID, rec.Provider, bundle.Scope, bundle.Xrefs); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	d.inventoryChanged(taskID)
	return rec, nil
}

// ExistingCodeSymbolVAs returns the subset of vas that already have non-empty
// disassembly or pseudocode stored for (taskID, artifactID) in either the
// shared re_symbols baseline or task-scoped re_task_symbol_overrides.
func (d *DB) ExistingCodeSymbolVAs(taskID, artifactID int64, vas []uint64) (map[uint64]bool, error) {
	out := make(map[uint64]bool)
	if len(vas) == 0 {
		return out, nil
	}
	seen := make(map[uint64]struct{}, len(vas))
	ids := make([]int64, 0, len(vas))
	for _, va := range vas {
		if _, dup := seen[va]; dup {
			continue
		}
		seen[va] = struct{}{}
		ids = append(ids, int64(va))
	}
	rows, err := d.Query(`
SELECT DISTINCT va FROM (
    SELECT va FROM re_symbols
    WHERE artifact_id = $1 AND va = ANY($3::bigint[])
      AND (btrim(COALESCE(disasm, '')) <> '' OR btrim(COALESCE(pseudocode, '')) <> '')
    UNION ALL
    SELECT va FROM re_task_symbol_overrides
    WHERE task_id = $2 AND artifact_id = $1 AND va = ANY($3::bigint[])
      AND (btrim(COALESCE(disasm, '')) <> '' OR btrim(COALESCE(pseudocode, '')) <> '')
) t`, artifactID, taskID, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var va int64
		if err := rows.Scan(&va); err != nil {
			return nil, err
		}
		out[uint64(va)] = true
	}
	return out, rows.Err()
}

// ListREAnalysisRecords lists analysis provenance records for an authorized task artifact.
func (d *DB) ListREAnalysisRecords(taskID, artifactID int64) ([]re.AnalysisRecord, error) {
	if _, _, err := d.GetTaskArtifact(taskID, artifactID); err != nil {
		return nil, err
	}
	rows, err := d.Query(`
SELECT id, COALESCE(task_id,0), artifact_id, provider, provider_version, analyst, sharing_notice, summary, created_at
FROM re_analysis_records
WHERE artifact_id = $1 AND (task_id IS NULL OR task_id = $2)
ORDER BY id DESC LIMIT 100`, artifactID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []re.AnalysisRecord{}
	for rows.Next() {
		var r re.AnalysisRecord
		var sumRaw []byte
		if err := rows.Scan(&r.ID, &r.TaskID, &r.ArtifactID, &r.Provider, &r.ProviderVersion, &r.Analyst, &r.SharingNotice, &sumRaw, &r.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(sumRaw, &r.Summary)
		out = append(out, r)
	}
	return out, rows.Err()
}

// TaskOverlaySymbolIDOffset separates synthetic negative IDs for task-scoped
// overlay-only symbols (-(TaskOverlaySymbolIDOffset + ov.id) <= -1_000_000_001)
// from positive shared re_symbols.id values and synthetic dynamic import IDs
// (-100_000 - idx). Values stay well within JavaScript Number.MAX_SAFE_INTEGER.
const TaskOverlaySymbolIDOffset int64 = 1_000_000_000

// TaskOverlayRowID extracts the underlying re_task_symbol_overrides.id from a
// synthetic task-overlay symbol ID.
func TaskOverlayRowID(symbolID int64) (int64, bool) {
	if symbolID >= -TaskOverlaySymbolIDOffset {
		return 0, false
	}
	return -symbolID - TaskOverlaySymbolIDOffset, true
}

// ListRESymbols returns symbols/functions for an authorized artifact with optional search and kind filter,
// merged with any task-scoped symbol overrides so sibling tasks sharing a binary remain isolated.
func (d *DB) ListRESymbols(taskID, artifactID int64, kind, query string, limit int) ([]re.Symbol, error) {
	if _, _, err := d.GetTaskArtifact(taskID, artifactID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	qPattern := "%"
	if strings.TrimSpace(query) != "" {
		qPattern = "%" + strings.ToLower(strings.TrimSpace(query)) + "%"
	}
	rows, err := d.Query(`
SELECT has_base, b_id, b_artifact_id, b_analysis_id, b_kind, b_name, b_demangled_name, b_section,
       b_va, b_rva, b_file_offset, b_size, b_pseudocode, b_disasm, b_signature, b_confidence, b_source, b_attrs,
       has_ov, o_kind, o_name, o_demangled_name, o_section,
       o_va, o_rva, o_file_offset, o_size, o_pseudocode, o_disasm, o_signature, o_confidence, o_source, o_attrs
FROM (
    SELECT true AS has_base,
           s.id AS b_id, s.artifact_id AS b_artifact_id, s.analysis_id AS b_analysis_id,
           s.kind AS b_kind, s.name AS b_name, s.demangled_name AS b_demangled_name, s.section AS b_section,
           s.va AS b_va, s.rva AS b_rva, s.file_offset AS b_file_offset, s.size AS b_size,
           s.pseudocode AS b_pseudocode, s.disasm AS b_disasm, s.signature AS b_signature,
           s.confidence AS b_confidence, s.source AS b_source, s.attrs AS b_attrs,
           (ov.va IS NOT NULL) AS has_ov,
           COALESCE(ov.kind, '') AS o_kind, COALESCE(ov.name, '') AS o_name,
           COALESCE(ov.demangled_name, '') AS o_demangled_name, COALESCE(ov.section, '') AS o_section,
           ov.va AS o_va, ov.rva AS o_rva, ov.file_offset AS o_file_offset, COALESCE(ov.size, 0) AS o_size,
           COALESCE(ov.pseudocode, '') AS o_pseudocode, COALESCE(ov.disasm, '') AS o_disasm,
           COALESCE(ov.signature, '') AS o_signature, COALESCE(ov.confidence, '') AS o_confidence,
           COALESCE(ov.source, '') AS o_source, COALESCE(ov.attrs, '{}'::jsonb) AS o_attrs,
           COALESCE(NULLIF(ov.kind, ''), s.kind) AS eff_kind,
           COALESCE(NULLIF(ov.name, ''), s.name) AS eff_name,
           COALESCE(NULLIF(ov.demangled_name, ''), s.demangled_name) AS eff_demangled_name,
           s.va AS eff_va
    FROM re_symbols s
    LEFT JOIN re_task_symbol_overrides ov
           ON ov.task_id = $5 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
    WHERE s.artifact_id = $1
    UNION ALL
    SELECT false AS has_base,
           -(1000000000::bigint + ov.id) AS b_id, ov.artifact_id AS b_artifact_id, NULL::bigint AS b_analysis_id,
           '' AS b_kind, '' AS b_name, '' AS b_demangled_name, '' AS b_section,
           NULL::bigint AS b_va, NULL::bigint AS b_rva, NULL::bigint AS b_file_offset, 0::bigint AS b_size,
           '' AS b_pseudocode, '' AS b_disasm, '' AS b_signature,
           '' AS b_confidence, '' AS b_source, '{}'::jsonb AS b_attrs,
           true AS has_ov,
           ov.kind AS o_kind, ov.name AS o_name,
           ov.demangled_name AS o_demangled_name, ov.section AS o_section,
           ov.va AS o_va, ov.rva AS o_rva, ov.file_offset AS o_file_offset, ov.size AS o_size,
           ov.pseudocode AS o_pseudocode, ov.disasm AS o_disasm,
           ov.signature AS o_signature, ov.confidence AS o_confidence,
           ov.source AS o_source, COALESCE(ov.attrs, '{}'::jsonb) AS o_attrs,
           COALESCE(NULLIF(ov.kind, ''), 'function') AS eff_kind,
           ov.name AS eff_name,
           ov.demangled_name AS eff_demangled_name,
           ov.va AS eff_va
    FROM re_task_symbol_overrides ov
    WHERE ov.task_id = $5 AND ov.artifact_id = $1
      AND NOT EXISTS (
        SELECT 1 FROM re_symbols s2 WHERE s2.artifact_id = ov.artifact_id AND s2.va = ov.va
      )
) merged
WHERE ($2 = '' OR eff_kind = $2)
  AND ($3 = '%' OR LOWER(eff_name) LIKE $3 OR LOWER(eff_demangled_name) LIKE $3)
ORDER BY eff_va ASC NULLS LAST, b_id ASC
LIMIT $4`, artifactID, strings.TrimSpace(kind), qPattern, limit, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []re.Symbol{}
	for rows.Next() {
		s, err := scanMergedRESymbol(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetRESymbol fetches a single symbol (including full pseudocode and disassembly) by ID,
// overlaid with task-scoped symbol mutations when present. Supports both positive shared
// re_symbols.id values and negative synthetic IDs (-(1000000000 + ov.id)) for task-overlay-only symbols.
func (d *DB) GetRESymbol(taskID, artifactID, symbolID int64) (*re.Symbol, error) {
	if _, _, err := d.GetTaskArtifact(taskID, artifactID); err != nil {
		return nil, err
	}
	if ovID, ok := TaskOverlayRowID(symbolID); ok {
		s, err := scanMergedRESymbol(d.QueryRow(`
SELECT (s.id IS NOT NULL) AS has_base,
       COALESCE(s.id, -(1000000000::bigint + ov.id)), ov.artifact_id, s.analysis_id,
       COALESCE(s.kind, ''), COALESCE(s.name, ''), COALESCE(s.demangled_name, ''), COALESCE(s.section, ''),
       s.va, s.rva, s.file_offset, COALESCE(s.size, 0),
       COALESCE(s.pseudocode, ''), COALESCE(s.disasm, ''), COALESCE(s.signature, ''),
       COALESCE(s.confidence, ''), COALESCE(s.source, ''), COALESCE(s.attrs, '{}'::jsonb),
       true AS has_ov,
       COALESCE(ov.kind, ''), COALESCE(ov.name, ''),
       COALESCE(ov.demangled_name, ''), COALESCE(ov.section, ''),
       ov.va, ov.rva, ov.file_offset, COALESCE(ov.size, 0),
       COALESCE(ov.pseudocode, ''), COALESCE(ov.disasm, ''),
       COALESCE(ov.signature, ''), COALESCE(ov.confidence, ''),
       COALESCE(ov.source, ''), COALESCE(ov.attrs, '{}'::jsonb)
FROM re_task_symbol_overrides ov
LEFT JOIN re_symbols s
       ON s.artifact_id = ov.artifact_id AND s.va = ov.va
WHERE ov.task_id = $1 AND ov.artifact_id = $2 AND ov.id = $3
ORDER BY s.id ASC NULLS LAST
LIMIT 1`, taskID, artifactID, ovID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrRESymbolNotFound
		}
		if err != nil {
			return nil, err
		}
		return &s, nil
	}
	s, err := scanMergedRESymbol(d.QueryRow(`
SELECT true AS has_base,
       s.id, s.artifact_id, s.analysis_id,
       s.kind, s.name, s.demangled_name, s.section,
       s.va, s.rva, s.file_offset, s.size,
       s.pseudocode, s.disasm, s.signature, s.confidence, s.source, s.attrs,
       (ov.va IS NOT NULL) AS has_ov,
       COALESCE(ov.kind, ''), COALESCE(ov.name, ''),
       COALESCE(ov.demangled_name, ''), COALESCE(ov.section, ''),
       ov.va, ov.rva, ov.file_offset, COALESCE(ov.size, 0),
       COALESCE(ov.pseudocode, ''), COALESCE(ov.disasm, ''),
       COALESCE(ov.signature, ''), COALESCE(ov.confidence, ''),
       COALESCE(ov.source, ''), COALESCE(ov.attrs, '{}'::jsonb)
FROM re_symbols s
LEFT JOIN re_task_symbol_overrides ov
       ON ov.task_id = $3 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
WHERE s.artifact_id = $1 AND s.id = $2`, artifactID, symbolID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRESymbolNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// GetRESymbolByVA resolves a symbol by exact VA or by the innermost function span
// [va, va+size) containing targetVA, overlaid with task-scoped symbol overrides.
func (d *DB) GetRESymbolByVA(taskID, artifactID int64, targetVA uint64) (*re.Symbol, error) {
	if _, _, err := d.GetTaskArtifact(taskID, artifactID); err != nil {
		return nil, err
	}
	s, err := scanMergedRESymbol(d.QueryRow(`
SELECT has_base, b_id, b_artifact_id, b_analysis_id, b_kind, b_name, b_demangled_name, b_section,
       b_va, b_rva, b_file_offset, b_size, b_pseudocode, b_disasm, b_signature, b_confidence, b_source, b_attrs,
       has_ov, o_kind, o_name, o_demangled_name, o_section,
       o_va, o_rva, o_file_offset, o_size, o_pseudocode, o_disasm, o_signature, o_confidence, o_source, o_attrs
FROM (
    SELECT true AS has_base,
           s.id AS b_id, s.artifact_id AS b_artifact_id, s.analysis_id AS b_analysis_id,
           s.kind AS b_kind, s.name AS b_name, s.demangled_name AS b_demangled_name, s.section AS b_section,
           s.va AS b_va, s.rva AS b_rva, s.file_offset AS b_file_offset, s.size AS b_size,
           s.pseudocode AS b_pseudocode, s.disasm AS b_disasm, s.signature AS b_signature,
           s.confidence AS b_confidence, s.source AS b_source, s.attrs AS b_attrs,
           (ov.va IS NOT NULL) AS has_ov,
           COALESCE(ov.kind, '') AS o_kind, COALESCE(ov.name, '') AS o_name,
           COALESCE(ov.demangled_name, '') AS o_demangled_name, COALESCE(ov.section, '') AS o_section,
           ov.va AS o_va, ov.rva AS o_rva, ov.file_offset AS o_file_offset, COALESCE(ov.size, 0) AS o_size,
           COALESCE(ov.pseudocode, '') AS o_pseudocode, COALESCE(ov.disasm, '') AS o_disasm,
           COALESCE(ov.signature, '') AS o_signature, COALESCE(ov.confidence, '') AS o_confidence,
           COALESCE(ov.source, '') AS o_source, COALESCE(ov.attrs, '{}'::jsonb) AS o_attrs,
           COALESCE(NULLIF(ov.kind, ''), s.kind) AS eff_kind,
           s.va AS eff_va,
           CASE WHEN COALESCE(ov.size, 0) > 0 THEN ov.size ELSE s.size END AS eff_size,
           (COALESCE(NULLIF(ov.pseudocode, ''), s.pseudocode) <> '') AS eff_has_pseudo,
           (COALESCE(NULLIF(ov.disasm, ''), s.disasm) <> '') AS eff_has_disasm
    FROM re_symbols s
    LEFT JOIN re_task_symbol_overrides ov
           ON ov.task_id = $3 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
    WHERE s.artifact_id = $1 AND s.va IS NOT NULL
    UNION ALL
    SELECT false AS has_base,
           -(1000000000::bigint + ov.id) AS b_id, ov.artifact_id AS b_artifact_id, NULL::bigint AS b_analysis_id,
           '' AS b_kind, '' AS b_name, '' AS b_demangled_name, '' AS b_section,
           NULL::bigint AS b_va, NULL::bigint AS b_rva, NULL::bigint AS b_file_offset, 0::bigint AS b_size,
           '' AS b_pseudocode, '' AS b_disasm, '' AS b_signature,
           '' AS b_confidence, '' AS b_source, '{}'::jsonb AS b_attrs,
           true AS has_ov,
           ov.kind AS o_kind, ov.name AS o_name,
           ov.demangled_name AS o_demangled_name, ov.section AS o_section,
           ov.va AS o_va, ov.rva AS o_rva, ov.file_offset AS o_file_offset, ov.size AS o_size,
           ov.pseudocode AS o_pseudocode, ov.disasm AS o_disasm,
           ov.signature AS o_signature, ov.confidence AS o_confidence,
           ov.source AS o_source, COALESCE(ov.attrs, '{}'::jsonb) AS o_attrs,
           COALESCE(NULLIF(ov.kind, ''), 'function') AS eff_kind,
           ov.va AS eff_va,
           ov.size AS eff_size,
           (ov.pseudocode <> '') AS eff_has_pseudo,
           (ov.disasm <> '') AS eff_has_disasm
    FROM re_task_symbol_overrides ov
    WHERE ov.task_id = $3 AND ov.artifact_id = $1
      AND NOT EXISTS (
        SELECT 1 FROM re_symbols s2 WHERE s2.artifact_id = ov.artifact_id AND s2.va = ov.va
      )
) merged
WHERE eff_va = $2 OR (eff_kind = 'function' AND eff_size > 0 AND eff_va <= $2 AND eff_va + eff_size > $2)
ORDER BY CASE WHEN eff_va = $2 THEN 0 ELSE 1 END ASC,
         CASE WHEN eff_kind = 'function' THEN 0 ELSE 1 END ASC,
         CASE WHEN eff_va = $2 THEN CASE WHEN eff_has_pseudo THEN 0 WHEN eff_has_disasm THEN 1 ELSE 2 END ELSE 0 END ASC,
         CASE WHEN eff_va = $2 THEN CASE WHEN eff_size > 0 THEN 0 ELSE 1 END ELSE 0 END ASC,
         CASE WHEN eff_va = $2 THEN b_id ELSE eff_size END ASC
LIMIT 1`, artifactID, int64(targetVA), taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRESymbolNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// HydrateRESymbol persists lazily decompiled Hex-Rays pseudocode and/or disassembly
// onto an existing symbol row while preserving per-field source provenance and
// clearing stale pseudocode diagnostics when pseudocode changes.
func (d *DB) HydrateRESymbol(artifactID, symbolID int64, pseudocode, disasm, signature, source string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	base, err := scanRESymbol(tx.QueryRow(`
SELECT id, artifact_id, analysis_id, kind, name, demangled_name, section, va, rva, file_offset, size,
       pseudocode, disasm, signature, confidence, source, attrs
FROM re_symbols
WHERE artifact_id = $1 AND id = $2
FOR UPDATE`, artifactID, symbolID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	merged := mergeSharedSymbol(base, re.Symbol{
		Pseudocode: pseudocode,
		Disasm:     disasm,
		Signature:  signature,
		Source:     source,
	}, 0, "")
	if _, err := tx.Exec(`
UPDATE re_symbols SET
    pseudocode = $1,
    disasm     = $2,
    signature  = $3,
    source     = $4,
    attrs      = $5,
    analysis_id = $6
WHERE artifact_id = $7 AND id = $8`,
		utf8Clean(merged.Pseudocode), utf8Clean(merged.Disasm), utf8Clean(merged.Signature),
		utf8Clean(merged.Source), marshalSymbolAttrs(merged.Attrs), merged.AnalysisID, artifactID, symbolID,
	); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.inventoryChanged(0)
	return nil
}

func scanRESymbol(row interface{ Scan(...any) error }) (re.Symbol, error) {
	var (
		s             re.Symbol
		va, rva, foff sql.NullInt64
		sz            int64
		attrsRaw      []byte
	)
	err := row.Scan(&s.ID, &s.ArtifactID, &s.AnalysisID, &s.Kind, &s.Name, &s.DemangledName, &s.Section,
		&va, &rva, &foff, &sz, &s.Pseudocode, &s.Disasm, &s.Signature, &s.Confidence, &s.Source, &attrsRaw)
	if err != nil {
		return s, err
	}
	s.VA = nullInt64ToUint64Ptr(va)
	s.RVA = nullInt64ToUint64Ptr(rva)
	s.FileOffset = nullInt64ToUint64Ptr(foff)
	if sz > 0 {
		s.Size = uint64(sz)
	}
	_ = json.Unmarshal(attrsRaw, &s.Attrs)
	return s, nil
}

// ListREXrefs queries incoming/outgoing cross-references by VA or symbol name.
func (d *DB) ListREXrefs(taskID, artifactID int64, targetVA *uint64, symbolName string, limit int) ([]re.Xref, error) {
	if _, _, err := d.GetTaskArtifact(taskID, artifactID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var vaFilter sql.NullInt64
	if targetVA != nil {
		vaFilter = sql.NullInt64{Int64: int64(*targetVA), Valid: true}
	}
	symFilter := strings.TrimSpace(symbolName)
	rows, err := d.Query(`
SELECT id, artifact_id, analysis_id, from_symbol, from_va, to_symbol, to_va, kind, resolution, source
FROM re_xrefs
WHERE artifact_id = $1
  AND (task_id IS NULL OR task_id = $6)
  AND (NOT $2::boolean OR from_va = $3 OR to_va = $3)
  AND ($4 = '' OR LOWER(from_symbol) = LOWER($4) OR LOWER(to_symbol) = LOWER($4))
ORDER BY id ASC
LIMIT $5`, artifactID, vaFilter.Valid, vaFilter.Int64, symFilter, limit, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []re.Xref{}
	for rows.Next() {
		var (
			x        re.Xref
			fva, tva sql.NullInt64
		)
		if err := rows.Scan(&x.ID, &x.ArtifactID, &x.AnalysisID, &x.FromSymbol, &fva, &x.ToSymbol, &tva, &x.Kind, &x.Resolution, &x.Source); err != nil {
			return nil, err
		}
		x.FromVA = nullInt64ToUint64Ptr(fva)
		x.ToVA = nullInt64ToUint64Ptr(tva)
		out = append(out, x)
	}
	return out, rows.Err()
}

// CreateREAnnotation validates and stores a persistent analyst/agent annotation.
// Ordinary observation/hypothesis annotations remain lightweight; status="verified"
// additionally verifies every cited traceable evidence_ref against PostgreSQL.
func (d *DB) CreateREAnnotation(in re.Annotation) (*re.Annotation, error) {
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	if in.Status == "" {
		in.Status = re.StateObservation
	}
	// Task-only symbols use a synthetic ID that cannot be stored in the
	// shared symbol FK. Resolve it before validating or dropping that ID.
	if in.SymbolID != nil {
		sym, err := d.GetRESymbol(in.TaskID, in.ArtifactID, *in.SymbolID)
		if err != nil {
			return nil, err
		}
		if in.VA != nil && sym.VA != nil && *in.VA != *sym.VA {
			return nil, errors.New("annotation VA does not match symbol_id")
		}
		if *in.SymbolID <= 0 {
			if sym.VA == nil {
				return nil, ErrRESymbolNotFound
			}
			in.VA, in.SymbolID = sym.VA, nil
		}
	} else if _, _, err := d.GetTaskArtifact(in.TaskID, in.ArtifactID); err != nil {
		return nil, err
	}
	if err := re.ValidateAnnotation(in); err != nil {
		return nil, err
	}
	if in.Status == re.StateVerified {
		refs, err := re.ParseTraceableEvidenceRefs(in.EvidenceRef)
		if err != nil {
			return nil, err
		}
		if err := d.verifyREAnnotationEvidenceRefs(in.TaskID, in.ArtifactID, refs, in.Comment); err != nil {
			return nil, err
		}
		// Normalize stored evidence_ref to canonical form (e.g. "fact:42, analysis:3").
		canon := make([]string, len(refs))
		for i, r := range refs {
			canon[i] = r.Raw
		}
		in.EvidenceRef = strings.Join(canon, ", ")
	}
	if in.Author == "" {
		in.Author = "analyst"
	}
	err := d.QueryRow(`
INSERT INTO re_annotations(task_id, artifact_id, symbol_id, va, rva, file_offset, renamed_to, label, comment, status, evidence_ref, author)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING id, created_at, updated_at`,
		in.TaskID, in.ArtifactID, in.SymbolID, uint64PtrToNullInt64(in.VA), uint64PtrToNullInt64(in.RVA),
		uint64PtrToNullInt64(in.FileOffset), utf8Clean(in.RenamedTo), utf8Clean(in.Label), utf8Clean(in.Comment),
		in.Status, utf8Clean(in.EvidenceRef), utf8Clean(in.Author),
	).Scan(&in.ID, &in.CreatedAt, &in.UpdatedAt)
	if err != nil {
		return nil, err
	}
	d.inventoryChanged(in.TaskID)
	return &in, nil
}

var (
	reJSONArtifactIDPat = regexp.MustCompile(`"artifact_id"\s*:\s*(\d+)`)
	reTextArtifactIDPat = regexp.MustCompile(`(?i)\bartifact(?:_id\s*=|\s*#|\s+id\s*=?\s*)(\d+)\b`)
)

type activityArtifactLinks struct {
	ArtifactIDs          map[int64]bool
	ExtractedArtifactIDs map[int64]bool
	StageLinks           map[[2]int64]bool
	Observation          string
}

func extractActivityArtifactLinks(metaRaw []byte, summary, detail string) activityArtifactLinks {
	out := activityArtifactLinks{
		ArtifactIDs:          map[int64]bool{},
		ExtractedArtifactIDs: map[int64]bool{},
		StageLinks:           map[[2]int64]bool{},
	}
	var m struct {
		ArtifactID           int64   `json:"artifact_id"`
		ArtifactIDs          []int64 `json:"artifact_ids"`
		ExtractedArtifactIDs []int64 `json:"extracted_artifact_ids"`
		Observation          string  `json:"observation"`
		StageLinks           []struct {
			From int64 `json:"from_artifact_id"`
			To   int64 `json:"to_artifact_id"`
		} `json:"stage_links"`
	}
	if len(metaRaw) > 0 {
		_ = json.Unmarshal(metaRaw, &m)
		if m.ArtifactID > 0 {
			out.ArtifactIDs[m.ArtifactID] = true
		}
		for _, id := range m.ArtifactIDs {
			if id > 0 {
				out.ArtifactIDs[id] = true
			}
		}
		for _, id := range m.ExtractedArtifactIDs {
			if id > 0 {
				out.ExtractedArtifactIDs[id] = true
			}
		}
		for _, sl := range m.StageLinks {
			if sl.From > 0 && sl.To > 0 {
				out.StageLinks[[2]int64{sl.From, sl.To}] = true
			}
		}
		out.Observation = strings.TrimSpace(m.Observation)
	}
	text := summary + "\n" + detail
	for _, match := range reJSONArtifactIDPat.FindAllStringSubmatch(text, 32) {
		if id, err := strconv.ParseInt(match[1], 10, 64); err == nil && id > 0 {
			out.ArtifactIDs[id] = true
		}
	}
	for _, match := range reTextArtifactIDPat.FindAllStringSubmatch(text, 32) {
		if id, err := strconv.ParseInt(match[1], 10, 64); err == nil && id > 0 {
			out.ArtifactIDs[id] = true
		}
	}
	return out
}

func (d *DB) hasTaskArtifactLineage(taskID, fromArtID, toArtID int64) bool {
	if fromArtID <= 0 || toArtID <= 0 {
		return false
	}
	if fromArtID == toArtID {
		return true
	}
	rows, err := d.Query(`SELECT artifact_id, parent_artifact_id FROM task_artifacts WHERE task_id = $1 AND parent_artifact_id IS NOT NULL`, taskID)
	if err != nil {
		return false
	}
	defer rows.Close()
	parentOf := map[int64]int64{}
	for rows.Next() {
		var child, parent int64
		if err := rows.Scan(&child, &parent); err == nil {
			parentOf[child] = parent
		}
	}
	// Check ancestor chain in either direction (A -> ... -> B or B -> ... -> A), max 8 hops
	walk := func(start, goal int64) bool {
		cur := start
		for hop := 0; hop < 8; hop++ {
			p, ok := parentOf[cur]
			if !ok || p <= 0 {
				return false
			}
			if p == goal {
				return true
			}
			cur = p
		}
		return false
	}
	return walk(toArtID, fromArtID) || walk(fromArtID, toArtID)
}

// verifyREAnnotationEvidenceRefs checks that every traceable reference cited by
// a status="verified" annotation exists in storage for this task/artifact and
// meets the same provenance bar as prove_goal. For activity:<id>, verifies that
// the activity observed targetArtifactID directly OR has a verifiable cross-stage
// lineage / data-flow bridge (A -> B) to targetArtifactID.
func (d *DB) verifyREAnnotationEvidenceRefs(taskID, artifactID int64, refs []re.TraceableEvidenceRef, comment string) error {
	targetArt, _, err := d.GetTaskArtifact(taskID, artifactID)
	if err != nil {
		return err
	}

	// Pre-collect any verified facts cited alongside activity refs so cross-stage
	// data-flow bridges documented in a co-cited verified fact are recognized.
	verifiedFactTexts := make([]string, 0, len(refs))

	for _, ref := range refs {
		if ref.Kind != "fact" {
			continue
		}
		var state string
		var payload []byte
		err := d.QueryRow(`
SELECT n.state, n.payload
FROM exploration_nodes n
JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE t.id = $1 AND n.id = $2 AND n.kind = 'fact'`, taskID, ref.ID).Scan(&state, &payload)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("verified annotation rejected: %s not found in task %d (keep status=\"hypothesis\" or cite a recorded fact:<id>)", ref.Raw, taskID)
		}
		if err != nil {
			return fmt.Errorf("verify %s: %w", ref.Raw, err)
		}
		if state == "origin" || state == "dismissed" {
			return fmt.Errorf("verified annotation rejected: %s has state %q and cannot verify a conclusion", ref.Raw, state)
		}
		fc := re.ClassifyFactPayload(payload)
		if fc.Tier != re.FactTierVerified {
			return fmt.Errorf("verified annotation rejected: %s is %s (confidence=%q, source=%q, provenance=%q); cite an observed tool_output/operator_input fact with verified provenance, or keep status=\"hypothesis\"",
				ref.Raw, fc.Tier, nzDefault(fc.Confidence, "unknown"), nzDefault(fc.Source, "unknown"), nzDefault(fc.Provenance, "unknown"))
		}
		verifiedFactTexts = append(verifiedFactTexts, string(payload))
	}

	for _, ref := range refs {
		switch ref.Kind {
		case "fact":
			// Already validated above.
		case "activity":
			var tool, summary, detail string
			var metaRaw []byte
			var isError bool
			err := d.QueryRow(`
SELECT COALESCE(a.tool,''), COALESCE(a.summary,''), COALESCE(a.detail,''), COALESCE(a.metadata,'{}'::jsonb), a.is_error
FROM activity a
JOIN tasks t ON t.exploration_id = a.exploration_id
WHERE t.id = $1 AND a.id = $2`, taskID, ref.ID).Scan(&tool, &summary, &detail, &metaRaw, &isError)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("verified annotation rejected: %s not found in task %d recorded activities", ref.Raw, taskID)
			}
			if err != nil {
				return fmt.Errorf("verify %s: %w", ref.Raw, err)
			}
			if isError {
				return fmt.Errorf("verified annotation rejected: %s failed with is_error=true and cannot verify a conclusion", ref.Raw)
			}
			links := extractActivityArtifactLinks(metaRaw, summary, detail)
			actTextLower := strings.ToLower(summary + "\n" + detail)
			shaPrefix := ""
			if targetArt != nil && len(targetArt.SHA256) >= 12 {
				shaPrefix = strings.ToLower(targetArt.SHA256[:12])
			}

			// 1. Direct single-stage match on target artifact
			if links.ArtifactIDs[artifactID] || links.ExtractedArtifactIDs[artifactID] ||
				(shaPrefix != "" && strings.Contains(actTextLower, shaPrefix)) {
				continue
			}

			// 2. Unlinked activity (no artifact association recorded) -> reject for verified (still allowed for hypothesis!)
			if len(links.ArtifactIDs) == 0 && len(links.ExtractedArtifactIDs) == 0 {
				return fmt.Errorf("verified annotation rejected: %s (%s) carries no artifact/stage link to artifact #%d (keep status=\"hypothesis\" for unlinked notes, or cite an activity that observed artifact #%d)",
					ref.Raw, nzDefault(tool, "activity"), artifactID, artifactID)
			}

			// 3. Cross-stage reference (activity observed stage A, annotation targets stage B):
			// allow only when A -> B lineage or explicit stage_links/data-flow bridge exists!
			crossStageOK := false
			var srcIDs []int64
			for srcID := range links.ArtifactIDs {
				srcIDs = append(srcIDs, srcID)
				if links.StageLinks[[2]int64{srcID, artifactID}] {
					crossStageOK = true
					break
				}
				if d.hasTaskArtifactLineage(taskID, srcID, artifactID) {
					crossStageOK = true
					break
				}
				// Check if a co-cited verified fact explicitly links both stage A and stage B
				for _, ft := range verifiedFactTexts {
					fl := strings.ToLower(ft)
					mentionsSrc := strings.Contains(fl, fmt.Sprintf("artifact #%d", srcID)) ||
						strings.Contains(fl, fmt.Sprintf("artifact_id=%d", srcID)) ||
						strings.Contains(fl, fmt.Sprintf(`"artifact_id":%d`, srcID))
					mentionsDst := strings.Contains(fl, fmt.Sprintf("artifact #%d", artifactID)) ||
						strings.Contains(fl, fmt.Sprintf("artifact_id=%d", artifactID)) ||
						strings.Contains(fl, fmt.Sprintf(`"artifact_id":%d`, artifactID)) ||
						(shaPrefix != "" && strings.Contains(fl, shaPrefix))
					if mentionsSrc && mentionsDst {
						crossStageOK = true
						break
					}
				}
				if crossStageOK {
					break
				}
			}
			_ = comment
			if !crossStageOK {
				return fmt.Errorf("verified annotation rejected: %s observed artifact(s) %v which have no verified lineage or data-flow link to target artifact #%d (keep status=\"hypothesis\" or establish cross-stage A -> B provenance)",
					ref.Raw, srcIDs, artifactID)
			}
		case "analysis":
			var exists int
			err := d.QueryRow(`
SELECT 1
FROM re_analysis_records
WHERE id = $1 AND artifact_id = $2 AND (task_id IS NULL OR task_id = $3)`, ref.ID, artifactID, taskID).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("verified annotation rejected: %s not found for task %d artifact %d", ref.Raw, taskID, artifactID)
			}
			if err != nil {
				return fmt.Errorf("verify %s: %w", ref.Raw, err)
			}
		case "finding":
			var status string
			err := d.QueryRow(`
SELECT COALESCE(status, '')
FROM findings
WHERE id = $1 AND task_id = $2`, ref.ID, taskID).Scan(&status)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("verified annotation rejected: %s not found in task %d", ref.Raw, taskID)
			}
			if err != nil {
				return fmt.Errorf("verify %s: %w", ref.Raw, err)
			}
			if FindingStatusInvalidatesGoal(status) {
				return fmt.Errorf("verified annotation rejected: %s has triage status %q and cannot verify a conclusion", ref.Raw, status)
			}
		case "binding":
			var exists int
			err := d.QueryRow(`
SELECT 1
FROM finding_artifact_bindings
WHERE id = $1 AND artifact_id = $2`, ref.ID, artifactID).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("verified annotation rejected: %s not found for artifact %d", ref.Raw, artifactID)
			}
			if err != nil {
				return fmt.Errorf("verify %s: %w", ref.Raw, err)
			}
		default:
			return fmt.Errorf("verified annotation rejected: unsupported evidence_ref %q", ref.Raw)
		}
	}
	return nil
}

// ListREAnnotations lists annotations for a task (optionally narrowed to one artifact).
func (d *DB) ListREAnnotations(taskID, artifactID int64) ([]re.Annotation, error) {
	rows, err := d.Query(`
SELECT id, task_id, artifact_id, symbol_id, va, rva, file_offset, renamed_to, label, comment, status, evidence_ref, author, created_at, updated_at
FROM re_annotations
WHERE task_id = $1 AND ($2 <= 0 OR artifact_id = $2)
ORDER BY updated_at DESC, id DESC`, taskID, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []re.Annotation{}
	for rows.Next() {
		var (
			a             re.Annotation
			va, rva, foff sql.NullInt64
		)
		if err := rows.Scan(&a.ID, &a.TaskID, &a.ArtifactID, &a.SymbolID, &va, &rva, &foff,
			&a.RenamedTo, &a.Label, &a.Comment, &a.Status, &a.EvidenceRef, &a.Author, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.VA = nullInt64ToUint64Ptr(va)
		a.RVA = nullInt64ToUint64Ptr(rva)
		a.FileOffset = nullInt64ToUint64Ptr(foff)
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteREAnnotation deletes one task-scoped annotation.
func (d *DB) DeleteREAnnotation(taskID, annotationID int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM re_annotations WHERE id=$1 AND task_id=$2`, annotationID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		d.inventoryChanged(taskID)
	}
	return n > 0, nil
}

// BindFindingArtifact attaches binary coordinate / excerpt provenance to a standalone finding.
func (d *DB) BindFindingArtifact(taskID int64, b re.FindingArtifactBinding) (*re.FindingArtifactBinding, error) {
	if taskID > 0 {
		if _, _, err := d.GetTaskArtifact(taskID, b.ArtifactID); err != nil {
			return nil, err
		}
	}
	if b.Role == "" {
		b.Role = "proof"
	}
	switch b.Role {
	case "proof", "supporting", "unpatched_baseline", "patched_target":
	default:
		return nil, fmt.Errorf("invalid artifact binding role %q", b.Role)
	}
	if b.VA == nil && b.RVA == nil && b.FileOffset == nil && strings.TrimSpace(b.SymbolName) == "" {
		return nil, errors.New("artifact binding requires at least one coordinate (va, rva, file_offset, or symbol_name)")
	}
	err := d.QueryRow(`
INSERT INTO finding_artifact_bindings(finding_id, artifact_id, role, symbol_name, va, rva, file_offset, byte_len, excerpt, provider, note, position)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,
        COALESCE((SELECT MAX(position)+1 FROM finding_artifact_bindings WHERE finding_id=$1), 0))
RETURNING id, position`,
		b.FindingID, b.ArtifactID, b.Role, utf8Clean(b.SymbolName),
		uint64PtrToNullInt64(b.VA), uint64PtrToNullInt64(b.RVA), uint64PtrToNullInt64(b.FileOffset),
		b.ByteLen, utf8Clean(b.Excerpt), nzDefault(b.Provider, "go-native"), utf8Clean(b.Note),
	).Scan(&b.ID, &b.Position)
	if err != nil {
		return nil, err
	}
	// Bump findings.evidence_version so stale report detection works identically to traffic bindings.
	_, _ = d.Exec(`UPDATE findings SET evidence_version = evidence_version + 1 WHERE id = $1`, b.FindingID)
	d.inventoryChanged(taskID)
	return &b, nil
}

// ListFindingArtifactBindings lists all artifact provenance bindings for findingID.
func (d *DB) ListFindingArtifactBindings(findingID int64) ([]re.FindingArtifactBinding, error) {
	rows, err := d.Query(`
SELECT b.id, b.finding_id, b.artifact_id, a.sha256, a.filename, b.role, b.symbol_name,
       b.va, b.rva, b.file_offset, b.byte_len, b.excerpt, b.provider, b.note, b.position
FROM finding_artifact_bindings b
JOIN re_artifacts a ON a.id = b.artifact_id
WHERE b.finding_id = $1
ORDER BY b.position ASC, b.id ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []re.FindingArtifactBinding{}
	for rows.Next() {
		var (
			b             re.FindingArtifactBinding
			va, rva, foff sql.NullInt64
		)
		if err := rows.Scan(&b.ID, &b.FindingID, &b.ArtifactID, &b.ArtifactSHA, &b.Filename,
			&b.Role, &b.SymbolName, &va, &rva, &foff, &b.ByteLen, &b.Excerpt, &b.Provider, &b.Note, &b.Position); err != nil {
			return nil, err
		}
		b.VA = nullInt64ToUint64Ptr(va)
		b.RVA = nullInt64ToUint64Ptr(rva)
		b.FileOffset = nullInt64ToUint64Ptr(foff)
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListFindingArtifactBindingsByNodeID loads all finding artifact provenance bindings for
// a task in a single query, keyed by findings.node_id (eliminating per-finding N+1 queries).
func (d *DB) ListFindingArtifactBindingsByNodeID(taskID int64) (map[int64][]re.FindingArtifactBinding, error) {
	out := map[int64][]re.FindingArtifactBinding{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT f.node_id, b.id, b.finding_id, b.artifact_id, a.sha256, a.filename, b.role, b.symbol_name,
       b.va, b.rva, b.file_offset, b.byte_len, b.excerpt, b.provider, b.note, b.position
FROM finding_artifact_bindings b
JOIN findings f ON f.id = b.finding_id
JOIN re_artifacts a ON a.id = b.artifact_id
WHERE f.task_id = $1 AND f.node_id IS NOT NULL
ORDER BY f.node_id ASC, b.position ASC, b.id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			nodeID        int64
			b             re.FindingArtifactBinding
			va, rva, foff sql.NullInt64
		)
		if err := rows.Scan(&nodeID, &b.ID, &b.FindingID, &b.ArtifactID, &b.ArtifactSHA, &b.Filename,
			&b.Role, &b.SymbolName, &va, &rva, &foff, &b.ByteLen, &b.Excerpt, &b.Provider, &b.Note, &b.Position); err != nil {
			return nil, err
		}
		b.VA = nullInt64ToUint64Ptr(va)
		b.RVA = nullInt64ToUint64Ptr(rva)
		b.FileOffset = nullInt64ToUint64Ptr(foff)
		out[nodeID] = append(out[nodeID], b)
	}
	return out, rows.Err()
}

// VerifyREFindingProofForNode verifies whether an RE finding node has at least
// one bound artifact belonging to taskID with concrete binary coordinates.
func (s *ExplorationStore) VerifyREFindingProofForNode(ctx context.Context, taskID, nodeID int64) (*FindingProofCheck, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("exploration store is unavailable")
	}
	var findingID int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return &FindingProofCheck{
			Proven: false,
			Reason: "no standalone finding row exists for this node",
		}, nil
	}
	if err != nil {
		return nil, err
	}
	var matched int
	err = s.db.QueryRowContext(ctx, `
SELECT count(*)
FROM finding_artifact_bindings b
JOIN task_artifacts ta ON ta.artifact_id = b.artifact_id AND ta.task_id = $2
WHERE b.finding_id = $1
  AND (b.va IS NOT NULL OR b.rva IS NOT NULL OR b.file_offset IS NOT NULL OR b.symbol_name <> '')`,
		findingID, taskID).Scan(&matched)
	if err != nil {
		return nil, err
	}
	if matched == 0 {
		return &FindingProofCheck{
			Proven:    false,
			FindingID: findingID,
			Reason:    "RE finding has no bound task artifact evidence (use re_bind_finding_artifact with VA/RVA/file_offset/symbol)",
		}, nil
	}
	return &FindingProofCheck{
		Proven:    true,
		FindingID: findingID,
	}, nil
}

// REArtifactStats holds lightweight per-artifact counts for task overview rendering
// without pulling pseudocode or disassembly blobs on every planner heartbeat.
type REArtifactStats struct {
	SymbolCount     int
	AnnotationCount int
	Providers       []string
}

// SummarizeTaskArtifactStats returns per-artifact symbol counts (union of base
// re_symbols and task-scoped overrides), annotation counts, and distinct analysis
// providers for all artifacts attached to taskID.
func (d *DB) SummarizeTaskArtifactStats(taskID int64) (map[int64]REArtifactStats, error) {
	out := map[int64]REArtifactStats{}
	if d == nil || taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT ta.artifact_id,
       (SELECT COUNT(*) FROM (
            SELECT va FROM re_symbols WHERE artifact_id = ta.artifact_id
            UNION
            SELECT va FROM re_task_symbol_overrides WHERE task_id = $1 AND artifact_id = ta.artifact_id
        ) u) AS sym_count,
       (SELECT COUNT(*) FROM re_annotations WHERE task_id = $1 AND artifact_id = ta.artifact_id) AS anno_count
FROM task_artifacts ta
WHERE ta.task_id = $1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var artID int64
		var st REArtifactStats
		if err := rows.Scan(&artID, &st.SymbolCount, &st.AnnotationCount); err != nil {
			return nil, err
		}
		out[artID] = st
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	pRows, err := d.Query(`
SELECT DISTINCT r.artifact_id, r.provider
FROM re_analysis_records r
JOIN task_artifacts ta ON ta.artifact_id = r.artifact_id AND ta.task_id = $1
WHERE r.task_id IS NULL OR r.task_id = $1
ORDER BY r.artifact_id ASC, r.provider ASC`, taskID)
	if err != nil {
		return out, nil
	}
	defer pRows.Close()
	for pRows.Next() {
		var artID int64
		var prov string
		if err := pRows.Scan(&artID, &prov); err != nil {
			break
		}
		prov = strings.TrimSpace(prov)
		if prov == "" {
			continue
		}
		st := out[artID]
		st.Providers = append(st.Providers, prov)
		out[artID] = st
	}
	return out, nil
}

func nzDefault(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return strings.TrimSpace(s)
}
