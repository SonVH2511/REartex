package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/re"
)

const reIntelSourceCols = `id, task_id, title, publisher, url, source_type, published_at, updated_at_src, accessed_at, origin_type, cited_source_id, cited_source_ref, access_status, scope_note, created_at, updated_at`

func scanREIntelSource(scan func(dest ...any) error) (re.IntelSource, error) {
	var (
		s       re.IntelSource
		citedID sql.NullInt64
	)
	if err := scan(
		&s.ID, &s.TaskID, &s.Title, &s.Publisher, &s.URL, &s.SourceType,
		&s.PublishedAt, &s.UpdatedAtSrc, &s.AccessedAt,
		&s.OriginType, &citedID, &s.CitedSourceRef,
		&s.AccessStatus, &s.ScopeNote, &s.CreatedAt, &s.UpdatedAt,
	); err != nil {
		return re.IntelSource{}, err
	}
	if citedID.Valid {
		v := citedID.Int64
		s.CitedSourceID = &v
	}
	if s.SourceType == "" {
		s.SourceType = re.InferIntelSourceType(s.URL, s.Publisher, s.Title)
	}
	return s, nil
}

// UpsertREIntelSource inserts or updates a structured external intelligence source
// for a task. Validates that any cited_source_id exists on the same task and does
// not form a circular citation loop.
func (d *DB) UpsertREIntelSource(src re.IntelSource) (*re.IntelSource, error) {
	if src.TaskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	norm, err := re.ValidateAndNormalizeIntelSource(src)
	if err != nil {
		return nil, err
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1, $2)`, reIntelLockNamespace, norm.TaskID); err != nil {
		return nil, err
	}
	saved, err := upsertREIntelSource(tx, norm)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

func upsertREIntelSource(tx *sql.Tx, norm re.IntelSource) (*re.IntelSource, error) {
	if norm.CitedSourceID != nil {
		var citedTaskID int64
		if err := tx.QueryRow(`SELECT task_id FROM re_intel_sources WHERE id=$1`, *norm.CitedSourceID).Scan(&citedTaskID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("cited_source_id %d not found", *norm.CitedSourceID)
			}
			return nil, err
		}
		if citedTaskID != norm.TaskID {
			return nil, fmt.Errorf("cited_source_id %d belongs to another task", *norm.CitedSourceID)
		}
		// Prevent cycles when updating an existing row.
		if norm.ID > 0 {
			existing, err := listREIntelSources(tx, norm.TaskID)
			if err != nil {
				return nil, err
			}
			byID := make(map[int64]re.IntelSource, len(existing))
			for _, item := range existing {
				byID[item.ID] = item
			}
			seen := map[int64]bool{norm.ID: true}
			cur := *norm.CitedSourceID
			for cur > 0 {
				if seen[cur] {
					return nil, errors.New("cited_source_id creates a circular citation loop")
				}
				seen[cur] = true
				next, ok := byID[cur]
				if !ok || next.CitedSourceID == nil {
					break
				}
				cur = *next.CitedSourceID
			}
		}
	}

	var citedVal any
	if norm.CitedSourceID != nil {
		citedVal = *norm.CitedSourceID
	}

	if norm.ID > 0 {
		row := tx.QueryRow(`
UPDATE re_intel_sources
SET title=$1, publisher=$2, url=$3, source_type=$4, published_at=$5, updated_at_src=$6, accessed_at=$7,
    origin_type=$8, cited_source_id=$9, cited_source_ref=$10, access_status=$11,
    scope_note=$12, updated_at=now()
WHERE id=$13 AND task_id=$14
RETURNING `+reIntelSourceCols,
			norm.Title, norm.Publisher, norm.URL, norm.SourceType, norm.PublishedAt, norm.UpdatedAtSrc, norm.AccessedAt,
			norm.OriginType, citedVal, norm.CitedSourceRef, norm.AccessStatus, norm.ScopeNote,
			norm.ID, norm.TaskID,
		)
		saved, err := scanREIntelSource(row.Scan)
		if err != nil {
			return nil, err
		}
		return &saved, nil
	}

	row := tx.QueryRow(`
INSERT INTO re_intel_sources(
    task_id, title, publisher, url, source_type, published_at, updated_at_src, accessed_at,
    origin_type, cited_source_id, cited_source_ref, access_status, scope_note
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING `+reIntelSourceCols,
		norm.TaskID, norm.Title, norm.Publisher, norm.URL, norm.SourceType, norm.PublishedAt, norm.UpdatedAtSrc, norm.AccessedAt,
		norm.OriginType, citedVal, norm.CitedSourceRef, norm.AccessStatus, norm.ScopeNote,
	)
	saved, err := scanREIntelSource(row.Scan)
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

// ListREIntelSources returns all structured external intelligence sources for a task.
func (d *DB) ListREIntelSources(taskID int64) ([]re.IntelSource, error) {
	return listREIntelSources(d, taskID)
}

func listREIntelSources(d rowsQuerier, taskID int64) ([]re.IntelSource, error) {
	rows, err := d.Query(`SELECT `+reIntelSourceCols+` FROM re_intel_sources WHERE task_id=$1 ORDER BY id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]re.IntelSource, 0)
	for rows.Next() {
		item, err := scanREIntelSource(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// REIntelSourceImpact lists downstream sources (excluding the selected source)
// and all claims that depend on any part of this citation chain.
type REIntelSourceImpact struct {
	SourceIDs []int64 `json:"referencing_source_ids"`
	ClaimIDs  []int64 `json:"referencing_claim_ids"`
}

// UNION handles convergent paths and terminates even for legacy cyclic data.
func intelSourceImpact(q rowsQuerier, taskID, sourceID int64) (REIntelSourceImpact, error) {
	out := REIntelSourceImpact{SourceIDs: []int64{}, ClaimIDs: []int64{}}
	rows, err := q.Query(`
WITH RECURSIVE affected(id) AS (
    SELECT id FROM re_intel_sources WHERE task_id=$1 AND id=$2
    UNION
    SELECT s.id FROM re_intel_sources s JOIN affected a ON s.cited_source_id=a.id WHERE s.task_id=$1
)
SELECT false AS is_claim, id FROM affected WHERE id <> $2
UNION ALL
SELECT true, c.id FROM re_intel_claims c WHERE c.task_id=$1 AND EXISTS (
    SELECT 1 FROM jsonb_array_elements(NULLIF(c.evidence_links, 'null'::jsonb)) AS link
    JOIN affected a ON a.id::text IN (link->>'source_id', link->>'cited_original_source_id')
)
ORDER BY 1, 2`, taskID, sourceID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var claim bool
		var id int64
		if err := rows.Scan(&claim, &id); err != nil {
			return out, err
		}
		if claim {
			out.ClaimIDs = append(out.ClaimIDs, id)
		} else {
			out.SourceIDs = append(out.SourceIDs, id)
		}
	}
	return out, rows.Err()
}

func (d *DB) ListREIntelClaimIDsReferencingSource(taskID, sourceID int64) ([]int64, error) {
	impact, err := intelSourceImpact(d, taskID, sourceID)
	return impact.ClaimIDs, err
}

var ErrIntelSourceInUse = errors.New("intelligence source is referenced by other sources or claims")

// Source rewrites, deletes and claim writes share the same task-scoped lock.
const reIntelLockNamespace int32 = 733774201

// DeleteREIntelSource retains the unconditional semantics of the low-level API.
func (d *DB) DeleteREIntelSource(taskID, sourceID int64) error {
	_, err := d.DeleteREIntelSourceChecked(taskID, sourceID, true)
	return err
}

func (d *DB) DeleteREIntelSourceChecked(taskID, sourceID int64, force bool) ([]int64, error) {
	impact, err := d.DeleteREIntelSourceWithImpact(taskID, sourceID, force)
	return impact.ClaimIDs, err
}

// DeleteREIntelSourceWithImpact returns the exact impact seen under the delete lock.
func (d *DB) DeleteREIntelSourceWithImpact(taskID, sourceID int64, force bool) (REIntelSourceImpact, error) {
	var impact REIntelSourceImpact
	tx, err := d.Begin()
	if err != nil {
		return impact, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1, $2)`, reIntelLockNamespace, taskID); err != nil {
		return impact, err
	}
	impact, err = intelSourceImpact(tx, taskID, sourceID)
	if err != nil {
		return impact, err
	}
	if !force && (len(impact.ClaimIDs) != 0 || len(impact.SourceIDs) != 0) {
		return impact, ErrIntelSourceInUse
	}
	if _, err := tx.Exec(`DELETE FROM re_intel_sources WHERE task_id=$1 AND id=$2`, taskID, sourceID); err != nil {
		return impact, err
	}
	return impact, tx.Commit()
}

// GetREIntelSummary returns lightweight counts for Overview/widgets in a single query
// without loading reports, flow graphs, PoCs, or claim/source bodies.
func (d *DB) GetREIntelSummary(taskID int64) (re.IntelSummary, error) {
	var s re.IntelSummary
	err := d.QueryRow(`
SELECT
    (SELECT COUNT(*) FROM re_intel_sources WHERE task_id=$1),
    (SELECT COUNT(*) FROM re_intel_sources WHERE task_id=$1 AND access_status='full_text_read'),
    (SELECT COUNT(*) FROM re_intel_claims WHERE task_id=$1),
    (SELECT COUNT(*) FROM re_ti_lookups WHERE task_id=$1),
    (SELECT COUNT(*) FROM re_iocs WHERE task_id=$1)`, taskID).Scan(
		&s.Sources, &s.FullTextSources, &s.Claims, &s.TILookups, &s.IOCs,
	)
	return s, err
}

const reIntelClaimCols = `id, task_id, statement, subject, timeframe, scope, confidence, rationale, revision_trigger, category, evidence_links, created_at, updated_at`

func scanREIntelClaim(scan func(dest ...any) error) (re.IntelClaim, error) {
	var (
		c        re.IntelClaim
		linksRaw []byte
	)
	if err := scan(
		&c.ID, &c.TaskID, &c.Statement, &c.Subject, &c.Timeframe, &c.Scope,
		&c.Confidence, &c.Rationale, &c.RevisionTrigger, &c.Category,
		&linksRaw, &c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return re.IntelClaim{}, err
	}
	if len(linksRaw) > 0 {
		var links []re.IntelEvidenceLink
		if err := json.Unmarshal(linksRaw, &links); err == nil {
			c.EvidenceLinks = links
		}
	}
	if c.EvidenceLinks == nil {
		c.EvidenceLinks = []re.IntelEvidenceLink{}
	}
	return c, nil
}

// UpsertREIntelClaim inserts or updates a scoped analytical claim with passage-level
// evidence links. Validates that every referenced source_id / cited_original_source_id
// exists on the same task.
func (d *DB) UpsertREIntelClaim(cl re.IntelClaim) (*re.IntelClaim, error) {
	if cl.TaskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	norm, err := re.ValidateAndNormalizeIntelClaim(cl)
	if err != nil {
		return nil, err
	}

	linksJSON, err := json.Marshal(norm.EvidenceLinks)
	if err != nil {
		return nil, err
	}

	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1, $2)`, reIntelLockNamespace, norm.TaskID); err != nil {
		return nil, err
	}

	// Verify all referenced external source IDs exist on the same task inside the locked tx.
	needSourceIDs := map[int64]bool{}
	for _, lk := range norm.EvidenceLinks {
		if lk.SourceID != nil {
			needSourceIDs[*lk.SourceID] = true
		}
		if lk.CitedOriginalSourceID != nil {
			needSourceIDs[*lk.CitedOriginalSourceID] = true
		}
	}
	if len(needSourceIDs) > 0 {
		rows, err := tx.Query(`SELECT id FROM re_intel_sources WHERE task_id=$1`, norm.TaskID)
		if err != nil {
			return nil, err
		}
		valid := make(map[int64]bool)
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			valid[id] = true
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for sid := range needSourceIDs {
			if !valid[sid] {
				return nil, fmt.Errorf("evidence link references source_id %d which does not exist on task %d", sid, norm.TaskID)
			}
		}
	}

	if norm.ID > 0 {
		row := tx.QueryRow(`
UPDATE re_intel_claims
SET statement=$1, subject=$2, timeframe=$3, scope=$4, confidence=$5,
    rationale=$6, revision_trigger=$7, category=$8, evidence_links=$9::jsonb, updated_at=now()
WHERE id=$10 AND task_id=$11
RETURNING `+reIntelClaimCols,
			norm.Statement, norm.Subject, norm.Timeframe, norm.Scope, norm.Confidence,
			norm.Rationale, norm.RevisionTrigger, norm.Category, string(linksJSON),
			norm.ID, norm.TaskID,
		)
		saved, err := scanREIntelClaim(row.Scan)
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &saved, nil
	}

	row := tx.QueryRow(`
INSERT INTO re_intel_claims(
    task_id, statement, subject, timeframe, scope, confidence,
    rationale, revision_trigger, category, evidence_links
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)
RETURNING `+reIntelClaimCols,
		norm.TaskID, norm.Statement, norm.Subject, norm.Timeframe, norm.Scope, norm.Confidence,
		norm.Rationale, norm.RevisionTrigger, norm.Category, string(linksJSON),
	)
	saved, err := scanREIntelClaim(row.Scan)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &saved, nil
}

// ListREIntelClaims returns all scoped analytical claims for a task.
func (d *DB) ListREIntelClaims(taskID int64) ([]re.IntelClaim, error) {
	rows, err := d.Query(`SELECT `+reIntelClaimCols+` FROM re_intel_claims WHERE task_id=$1 ORDER BY id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]re.IntelClaim, 0)
	for rows.Next() {
		item, err := scanREIntelClaim(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeleteREIntelClaim deletes one analytical claim row scoped to taskID.
func (d *DB) DeleteREIntelClaim(taskID, claimID int64) error {
	_, err := d.Exec(`DELETE FROM re_intel_claims WHERE task_id=$1 AND id=$2`, taskID, claimID)
	return err
}

const reTILookupCols = `id, task_id, indicator, indicator_type, defanged, any_hit, families_json, tags_json, related_hashes_json, sources_json, pivot_urls_json, policy_note, queried_at, created_at`

func scanRETILookup(scan func(dest ...any) error) (re.TILookupRecord, error) {
	var (
		rec         re.TILookupRecord
		familiesRaw []byte
		tagsRaw     []byte
		hashesRaw   []byte
		sourcesRaw  []byte
		pivotsRaw   []byte
	)
	if err := scan(
		&rec.ID, &rec.TaskID, &rec.Indicator, &rec.IndicatorType, &rec.Defanged,
		&rec.AnyHit, &familiesRaw, &tagsRaw, &hashesRaw, &sourcesRaw, &pivotsRaw,
		&rec.PolicyNote, &rec.QueriedAt, &rec.CreatedAt,
	); err != nil {
		return re.TILookupRecord{}, err
	}
	for _, field := range []struct {
		raw  []byte
		dest any
	}{
		{familiesRaw, &rec.Families}, {tagsRaw, &rec.Tags}, {hashesRaw, &rec.RelatedHashes},
		{sourcesRaw, &rec.Sources}, {pivotsRaw, &rec.PivotURLs},
	} {
		if err := json.Unmarshal(field.raw, field.dest); err != nil {
			return re.TILookupRecord{}, fmt.Errorf("decode lookup %d: %w", rec.ID, err)
		}
	}
	if rec.Sources == nil {
		rec.Sources = []re.TISourceResult{}
	}
	return rec, nil
}

// SaveRETILookup persists one read-only TI/sandbox lookup snapshot for a task.
func (d *DB) SaveRETILookup(taskID int64, res *re.TILookupResult) (*re.TILookupRecord, error) {
	return d.saveRETILookup(taskID, re.TILookupRequest{}, res)
}

var ErrLookupRequestConflict = errors.New("request_id already used for another lookup")

func lookupRequestHash(req re.TILookupRequest) string {
	// Only the client payload participates. Objective and policy are server-only.
	b, _ := json.Marshal(req)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func (d *DB) savedLookup(taskID int64, req re.TILookupRequest) (*re.TILookupRecord, error) {
	row := d.QueryRow(`SELECT `+reTILookupCols+`, request_hash=$3 FROM re_ti_lookups WHERE task_id=$1 AND request_id=$2`, taskID, req.RequestID, lookupRequestHash(req))
	var matches bool
	saved, err := scanRETILookup(func(dest ...any) error { return row.Scan(append(dest, &matches)...) })
	if err != nil {
		return nil, err
	}
	if !matches {
		return nil, ErrLookupRequestConflict
	}
	return &saved, nil
}

func persistedLookupResult(saved *re.TILookupRecord) *re.TILookupResult {
	return &re.TILookupResult{
		ID: saved.ID, Persisted: true, Indicator: saved.Indicator, IndicatorType: saved.IndicatorType, Defanged: saved.Defanged,
		QueriedAt: saved.QueriedAt, PolicyNote: saved.PolicyNote, Families: saved.Families, Tags: saved.Tags,
		RelatedHashes: saved.RelatedHashes, Sources: saved.Sources, PivotURLs: saved.PivotURLs, AnyHit: saved.AnyHit,
	}
}

// ReplayRETILookup is scoped to a validated request and a single task.
func (d *DB) ReplayRETILookup(taskID int64, req re.TILookupRequest) (*re.TILookupResult, error) {
	if req.RequestID == "" || d == nil {
		return nil, nil
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	saved, err := d.savedLookup(taskID, req)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return persistedLookupResult(saved), nil
}

// PersistRETILookup keeps a usable transient result on write failure. The ID
// and all displayed fields must come from the same snapshot, even on a retry.
func (d *DB) PersistRETILookup(taskID int64, req re.TILookupRequest, res *re.TILookupResult) (*re.TILookupResult, error) {
	saved, err := d.saveRETILookup(taskID, req, res)
	if err != nil || saved == nil || saved.ID <= 0 {
		if err == nil {
			err = errors.New("lookup has no stored ID")
		}
		if res == nil {
			return nil, err
		}
		transient := *res
		transient.ID, transient.Persisted = 0, false
		transient.PersistError = "Could not write the lookup history. Retry to save it."
		if d == nil {
			transient.PersistError = "PostgreSQL store unavailable"
		}
		return &transient, err
	}
	return persistedLookupResult(saved), nil
}

func (d *DB) saveRETILookup(taskID int64, req re.TILookupRequest, res *re.TILookupResult) (*re.TILookupRecord, error) {
	if d == nil {
		return nil, errors.New("PostgreSQL store unavailable")
	}
	if taskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	if res == nil || res.Indicator == "" {
		return nil, errors.New("lookup result with indicator is required")
	}
	// Never turn an encoding failure into a successful but empty history row.
	var fields [5]string
	for i, field := range []any{res.Families, res.Tags, res.RelatedHashes, res.Sources, res.PivotURLs} {
		raw, err := json.Marshal(field)
		if err != nil {
			return nil, fmt.Errorf("encode lookup: %w", err)
		}
		fields[i] = string(raw)
		if fields[i] == "null" {
			fields[i] = "[]"
			if i == len(fields)-1 {
				fields[i] = "{}"
			}
		}
	}
	row := d.QueryRow(`
INSERT INTO re_ti_lookups(
    task_id, indicator, indicator_type, defanged, any_hit,
    families_json, tags_json, related_hashes_json, sources_json, pivot_urls_json,
    policy_note, queried_at, request_id, request_hash
)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9::jsonb,$10::jsonb,$11,$12,NULLIF($13,''),CASE WHEN $13='' THEN NULL ELSE $14 END)
ON CONFLICT (task_id,request_id) WHERE request_id IS NOT NULL DO NOTHING
RETURNING `+reTILookupCols,
		taskID, res.Indicator, res.IndicatorType, res.Defanged, res.AnyHit,
		fields[0], fields[1], fields[2], fields[3], fields[4],
		res.PolicyNote, res.QueriedAt, req.RequestID, lookupRequestHash(req),
	)
	saved, err := scanRETILookup(row.Scan)
	if errors.Is(err, sql.ErrNoRows) && req.RequestID != "" {
		// New statement sees a concurrent winner after the unique index wait.
		return d.savedLookup(taskID, req)
	}
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

// ListRETILookups returns persisted read-only TI/sandbox lookups for a task (newest first).
func (d *DB) ListRETILookups(taskID int64) ([]re.TILookupRecord, error) {
	return d.ListRETILookupsPage(taskID, 0)
}

// ListRETILookupsPage returns up to limit persisted TI/sandbox lookups for a task (newest first).
// When limit <= 0, returns all rows for the task.
func (d *DB) ListRETILookupsPage(taskID int64, limit int) ([]re.TILookupRecord, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if limit > 0 {
		rows, err = d.Query(`SELECT `+reTILookupCols+` FROM re_ti_lookups WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	} else {
		rows, err = d.Query(`SELECT `+reTILookupCols+` FROM re_ti_lookups WHERE task_id=$1 ORDER BY id DESC`, taskID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]re.TILookupRecord, 0)
	for rows.Next() {
		item, err := scanRETILookup(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeleteRETILookup deletes one persisted TI lookup record scoped to taskID.
func (d *DB) DeleteRETILookup(taskID, lookupID int64) error {
	_, err := d.Exec(`DELETE FROM re_ti_lookups WHERE task_id=$1 AND id=$2`, taskID, lookupID)
	return err
}
