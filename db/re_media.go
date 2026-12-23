package db

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/re"
)

const selectPoC = `SELECT id, task_id, artifact_id, symbol_id, va, title, behavior_group, source_tool,
       description, deobfuscated, filename, mime_type, width, height, evidence_ref,
       client_approved, created_at, COALESCE(image_version,'')
FROM re_poc_media WHERE task_id = $1`

func scanPoC(row interface{ Scan(...any) error }) (*re.PoCMedia, error) {
	var p re.PoCMedia
	var va sql.NullInt64
	err := row.Scan(&p.ID, &p.TaskID, &p.ArtifactID, &p.SymbolID, &va, &p.Title, &p.BehaviorGroup, &p.SourceTool,
		&p.Description, &p.Deobfuscated, &p.Filename, &p.MimeType, &p.Width, &p.Height, &p.EvidenceRef, &p.ClientApproved, &p.CreatedAt, &p.ImageVersion)
	if err != nil {
		return nil, err
	}
	p.VA = nullInt64ToUint64Ptr(va)
	return &p, nil
}

func (d *DB) ListREPoCMedia(taskID int64) ([]re.PoCMedia, error) {
	rows, err := d.Query(selectPoC+" ORDER BY id", taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]re.PoCMedia, 0)
	for rows.Next() {
		p, err := scanPoC(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (d *DB) GetREPoCMedia(taskID, id int64) (*re.PoCMedia, error) {
	return getPoC(d, taskID, id, false)
}

func getPoC(q queryRower, taskID, id int64, lock bool) (*re.PoCMedia, error) {
	query := selectPoC + " AND id=$2"
	if lock {
		query += " FOR UPDATE"
	}
	p, err := scanPoC(q.QueryRow(query, taskID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

func (d *DB) InsertREPoCMedia(p re.PoCMedia) (*re.PoCMedia, error) {
	if p.ImageVersion != "" {
		return nil, errors.New("use SaveREPoCImage for versioned media")
	}
	return insertPoC(d, p)
}

func insertPoC(q queryRower, p re.PoCMedia) (*re.PoCMedia, error) {
	if p.TaskID <= 0 || strings.TrimSpace(p.Filename) == "" {
		return nil, errors.New("task_id and filename are required")
	}
	if strings.TrimSpace(p.BehaviorGroup) == "" {
		p.BehaviorGroup = "other"
	}
	if strings.TrimSpace(p.SourceTool) == "" {
		p.SourceTool = "reartex_viewer"
	}
	if strings.TrimSpace(p.MimeType) == "" {
		p.MimeType = "image/png"
	}
	if p.SymbolID != nil && *p.SymbolID <= 0 {
		p.SymbolID = nil
	}
	err := q.QueryRow(`
INSERT INTO re_poc_media(task_id, artifact_id, symbol_id, va, title, behavior_group, source_tool,
                         description, deobfuscated, filename, mime_type, width, height, evidence_ref, client_approved,image_version)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,NULLIF($16,''))
RETURNING id, created_at`,
		p.TaskID, p.ArtifactID, p.SymbolID, uint64PtrToNullInt64(p.VA),
		strings.TrimSpace(p.Title), p.BehaviorGroup, p.SourceTool,
		strings.TrimSpace(p.Description), p.Deobfuscated, p.Filename,
		p.MimeType, p.Width, p.Height, strings.TrimSpace(p.EvidenceRef), p.ClientApproved, p.ImageVersion,
	).Scan(&p.ID, &p.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

var ErrPoCChanged = errors.New("image changed, reload it before editing or approving")
var ErrPoCGone = errors.New("image no longer exists")

// Serialize publication and orphan collection across processes. Only generated
// versions inside this task's dedicated directory can be collected.
func lockPoCMedia(tx *sql.Tx, taskID int64) error {
	_, err := tx.Exec(`SELECT pg_advisory_xact_lock(741902,$1::int)`, int32(taskID))
	return err
}

func sweepPoCs(tx *sql.Tx, dir string, taskID int64) error {
	rows, err := tx.Query(`SELECT image_version FROM re_poc_media WHERE task_id=$1 AND image_version IS NOT NULL`, taskID)
	if err != nil {
		return err
	}
	defer rows.Close()
	live := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		live[name] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return re.SweepPoCRevisions(dir, live)
}

// SaveREPoCImage publishes new bytes before changing the pointer. A failed SQL
// commit can be ambiguous, so unreferenced files are reclaimed only after a
// grace period on the next write. Readers never need a half-written file.
func (d *DB) SaveREPoCImage(dir string, base *re.PoCMedia, p re.PoCMedia, data []byte) (*re.PoCMedia, error) {
	if p.TaskID <= 0 || dir == "" || (base != nil && (base.ID <= 0 || p.TaskID != base.TaskID)) {
		return nil, errors.New("invalid media task or directory")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = lockPoCMedia(tx, p.TaskID); err != nil {
		return nil, err
	}
	var old *re.PoCMedia
	if base != nil {
		old, err = getPoC(tx, p.TaskID, base.ID, true)
		if err != nil {
			return nil, err
		}
		if old == nil {
			return nil, ErrPoCGone
		}
		if old.ImageVersion != base.ImageVersion || old.Filename != base.Filename {
			return nil, ErrPoCChanged
		}
	}
	if err = sweepPoCs(tx, dir, p.TaskID); err != nil {
		return nil, err
	}
	p.ImageVersion, err = re.WritePoCRevision(dir, data)
	if err != nil {
		return nil, err
	}
	p.ClientApproved = false
	var saved *re.PoCMedia
	if old == nil {
		ext := ".png"
		if p.MimeType == "image/jpeg" {
			ext = ".jpg"
		}
		p.Filename = fmt.Sprintf("poc_%s_%s%s", p.ImageVersion[:32], re.SanitizePoCSlug(p.Title), ext)
		saved, err = insertPoC(tx, p)
	} else {
		if old.ClientApproved {
			previous, readErr := re.ReadPoCImage(dir, *old)
			p.ClientApproved = readErr == nil && bytes.Equal(previous, data)
		}
		if err = re.RetirePoCRevision(dir, old.ImageVersion); err != nil {
			return nil, err
		}
		saved, err = updatePoC(tx, old, p)
	}
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return saved, nil
}

func updatePoC(tx *sql.Tx, existing *re.PoCMedia, p re.PoCMedia) (*re.PoCMedia, error) {
	if p.ArtifactID != nil && *p.ArtifactID > 0 {
		existing.ArtifactID = p.ArtifactID
	}
	if p.SymbolID != nil && *p.SymbolID > 0 {
		existing.SymbolID = p.SymbolID
	}
	if p.VA != nil {
		existing.VA = p.VA
	}
	if s := strings.TrimSpace(p.Title); s != "" {
		existing.Title = s
	}
	if s := strings.TrimSpace(p.BehaviorGroup); s != "" {
		existing.BehaviorGroup = s
	}
	if s := strings.TrimSpace(p.SourceTool); s != "" {
		existing.SourceTool = s
	}
	if s := strings.TrimSpace(p.Description); s != "" {
		existing.Description = s
	}
	if s := strings.TrimSpace(p.EvidenceRef); s != "" {
		existing.EvidenceRef = s
	}
	if p.Deobfuscated {
		existing.Deobfuscated = true
	}
	if s := strings.TrimSpace(p.MimeType); s != "" {
		existing.MimeType = s
	}
	if p.Width > 0 {
		existing.Width = p.Width
	}
	if p.Height > 0 {
		existing.Height = p.Height
	}
	res, err := tx.Exec(`
UPDATE re_poc_media
SET artifact_id=$1, symbol_id=$2, va=$3, title=$4, behavior_group=$5, source_tool=$6,
    description=$7, deobfuscated=$8, mime_type=$9, width=$10, height=$11, evidence_ref=$12,
    image_version=$15,client_approved=$16
WHERE task_id=$13 AND id=$14 AND COALESCE(image_version,'')=$17`,
		existing.ArtifactID, existing.SymbolID, uint64PtrToNullInt64(existing.VA),
		existing.Title, existing.BehaviorGroup, existing.SourceTool,
		existing.Description, existing.Deobfuscated, existing.MimeType,
		existing.Width, existing.Height, existing.EvidenceRef,
		existing.TaskID, existing.ID, p.ImageVersion, p.ClientApproved, existing.ImageVersion,
	)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n != 1 {
		return nil, ErrPoCChanged
	}
	existing.ImageVersion, existing.ClientApproved = p.ImageVersion, p.ClientApproved
	return existing, nil
}

// Approval refers to the revision actually viewed. A legacy request without a
// version can only grant approval to a legacy file. Revoking is always safe.
func (d *DB) SetREPoCMediaClientApproved(taskID, id int64, approved bool, version string) (*re.PoCMedia, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	p, err := getPoC(tx, taskID, id, true)
	if err != nil || p == nil {
		return nil, err
	}
	if (approved || version != "") && p.ImageVersion != version {
		return nil, ErrPoCChanged
	}
	if _, err = tx.Exec(`UPDATE re_poc_media SET client_approved=$1 WHERE task_id=$2 AND id=$3`, approved, taskID, id); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	p.ClientApproved = approved
	return p, nil
}

func (d *DB) DeleteREPoCMedia(dir string, taskID, id int64, expected *string) (*re.PoCMedia, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = lockPoCMedia(tx, taskID); err != nil {
		return nil, err
	}
	old, err := getPoC(tx, taskID, id, true)
	if err != nil || old == nil {
		return nil, err
	}
	// A missing token is a legacy client's assertion that it saw an unversioned
	// image, not permission to delete a replacement. Compare under the row lock.
	reviewedVersion := ""
	if expected != nil {
		reviewedVersion = *expected
	}
	if old.ImageVersion != reviewedVersion {
		return nil, ErrPoCChanged
	}
	if err = re.RetirePoCRevision(dir, old.ImageVersion); err != nil {
		return nil, err
	}
	res, err := tx.Exec(`DELETE FROM re_poc_media WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n != 1 {
		return nil, ErrPoCGone
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return old, nil
}
