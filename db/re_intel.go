package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/re"
)

const reIntelSourceCols = `id, task_id, title, publisher, url, published_at, updated_at_src, accessed_at, origin_type, cited_source_id, cited_source_ref, access_status, scope_note, created_at, updated_at`

func scanREIntelSource(scan func(dest ...any) error) (re.IntelSource, error) {
	var (
		s       re.IntelSource
		citedID sql.NullInt64
	)
	if err := scan(
		&s.ID, &s.TaskID, &s.Title, &s.Publisher, &s.URL,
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
	if norm.CitedSourceID != nil {
		var citedTaskID int64
		if err := d.QueryRow(`SELECT task_id FROM re_intel_sources WHERE id=$1`, *norm.CitedSourceID).Scan(&citedTaskID); err != nil {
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
			existing, err := d.ListREIntelSources(norm.TaskID)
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
		row := d.QueryRow(`
UPDATE re_intel_sources
SET title=$1, publisher=$2, url=$3, published_at=$4, updated_at_src=$5, accessed_at=$6,
    origin_type=$7, cited_source_id=$8, cited_source_ref=$9, access_status=$10,
    scope_note=$11, updated_at=now()
WHERE id=$12 AND task_id=$13
RETURNING `+reIntelSourceCols,
			norm.Title, norm.Publisher, norm.URL, norm.PublishedAt, norm.UpdatedAtSrc, norm.AccessedAt,
			norm.OriginType, citedVal, norm.CitedSourceRef, norm.AccessStatus, norm.ScopeNote,
			norm.ID, norm.TaskID,
		)
		saved, err := scanREIntelSource(row.Scan)
		if err != nil {
			return nil, err
		}
		return &saved, nil
	}

	row := d.QueryRow(`
INSERT INTO re_intel_sources(
    task_id, title, publisher, url, published_at, updated_at_src, accessed_at,
    origin_type, cited_source_id, cited_source_ref, access_status, scope_note
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
RETURNING `+reIntelSourceCols,
		norm.TaskID, norm.Title, norm.Publisher, norm.URL, norm.PublishedAt, norm.UpdatedAtSrc, norm.AccessedAt,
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

// DeleteREIntelSource deletes one intelligence source row scoped to taskID.
func (d *DB) DeleteREIntelSource(taskID, sourceID int64) error {
	_, err := d.Exec(`DELETE FROM re_intel_sources WHERE task_id=$1 AND id=$2`, taskID, sourceID)
	return err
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

	// Verify all referenced external source IDs exist on the same task.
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
		sources, err := d.ListREIntelSources(norm.TaskID)
		if err != nil {
			return nil, err
		}
		valid := make(map[int64]bool, len(sources))
		for _, s := range sources {
			valid[s.ID] = true
		}
		for sid := range needSourceIDs {
			if !valid[sid] {
				return nil, fmt.Errorf("evidence link references source_id %d which does not exist on task %d", sid, norm.TaskID)
			}
		}
	}

	linksJSON, err := json.Marshal(norm.EvidenceLinks)
	if err != nil {
		return nil, err
	}

	if norm.ID > 0 {
		row := d.QueryRow(`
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
		return &saved, nil
	}

	row := d.QueryRow(`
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
