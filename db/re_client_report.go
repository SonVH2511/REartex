package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/re"
)

// ClientReportNoPriorHash is the sentinel expectedHash used when a caller asserts
// that no saved client report row should exist yet before writing.
const ClientReportNoPriorHash = "__none__"

// ErrClientReportConflict indicates another session modified the saved client report
// after the caller's last known content_hash.
type ErrClientReportConflict struct {
	ExpectedHash string
	Current      *re.ClientReport
}

func (e *ErrClientReportConflict) Error() string {
	return "client report was modified in another session; reload the latest version or confirm overwrite"
}

func normalizeClientReport(r re.ClientReport) re.ClientReport {
	lang := strings.ToLower(strings.TrimSpace(r.Language))
	if lang != "en" {
		lang = "vi"
	}
	r.Language = lang
	r.Title = strings.TrimSpace(r.Title)
	if strings.TrimSpace(r.UpdatedBy) == "" {
		r.UpdatedBy = "analyst"
	}
	return r
}

func normalizeApprovedAssets(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func marshalApprovedAssets(in map[string]string) []byte {
	norm := normalizeApprovedAssets(in)
	if len(norm) == 0 {
		return []byte("{}")
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return []byte("{}")
	}
	return b
}

func unmarshalApprovedAssets(raw []byte) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return normalizeApprovedAssets(m)
}

func populateClientReportHashes(r *re.ClientReport) {
	if r == nil {
		return
	}
	r.ApprovedAssets = normalizeApprovedAssets(r.ApprovedAssets)
	r.ContentHash = re.ClientReportContentHash(r.Language, r.Title, r.Markdown)
	r.BundleHash = re.ClientReportBundleHash(r.Language, r.Title, r.Markdown, r.ApprovedAssets)
}

func (d *DB) GetREClientReport(taskID int64) (*re.ClientReport, error) {
	var (
		r         re.ClientReport
		assetsRaw []byte
	)
	err := d.QueryRow(`
SELECT task_id, language, title, markdown, approved_assets, updated_by, updated_at
FROM re_client_reports
WHERE task_id = $1`, taskID).Scan(&r.TaskID, &r.Language, &r.Title, &r.Markdown, &assetsRaw, &r.UpdatedBy, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.ApprovedAssets = unmarshalApprovedAssets(assetsRaw)
	populateClientReportHashes(&r)
	return &r, nil
}

// SaveREClientReport only creates new reports. Updates require the version read
// by the caller, even when the caller did not send either hash.
func (d *DB) SaveREClientReport(r re.ClientReport) (*re.ClientReport, error) {
	return d.SaveREClientReportChecked(r, ClientReportNoPriorHash, "")
}

func (d *DB) SaveREClientReportChecked(r re.ClientReport, content, bundle string) (*re.ClientReport, error) {
	return d.WriteREClientReport(r, ClientReportWrite{ExpectedContentHash: content, ExpectedBundleHash: bundle})
}

type ClientReportWrite struct {
	ExpectedContentHash string            `json:"expected_content_hash"`
	ExpectedBundleHash  string            `json:"expected_bundle_hash"`
	ExpectedAssetHashes map[string]string `json:"expected_asset_hashes"`
	ReapproveAssets     bool              `json:"reapprove_assets"`
	Force               bool              `json:"force"`
	ReferencedAssets    map[string]bool   `json:"-"`
}

type ErrReportAssetChanged struct {
	Changed, Removed []string
	Current          map[string]string
}

func (e *ErrReportAssetChanged) Error() string {
	return "Referenced images or Flow diagrams changed. Review and explicitly re-approve them before saving."
}

// Check both the last approved revision and independent preview pins. A missing
// field in a request must never turn a force-save into implicit re-approval.
func (w ClientReportWrite) checkAssets(previous, live map[string]string) error {
	if w.ReapproveAssets {
		return nil
	}
	conflict := &ErrReportAssetChanged{Current: live}
	seen := make(map[string]bool)
	for _, pins := range []map[string]string{previous, w.ExpectedAssetHashes} {
		for name, digest := range pins {
			got, exists := live[name]
			if seen[name] || (!exists && !w.ReferencedAssets[name]) || (exists && got == digest) {
				continue
			}
			seen[name] = true
			if exists {
				conflict.Changed = append(conflict.Changed, name)
			} else {
				conflict.Removed = append(conflict.Removed, name)
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	sort.Strings(conflict.Changed)
	sort.Strings(conflict.Removed)
	return conflict
}

func (d *DB) WriteREClientReport(r re.ClientReport, w ClientReportWrite) (*re.ClientReport, error) {
	expContent, expBundle := strings.TrimSpace(w.ExpectedContentHash), strings.TrimSpace(w.ExpectedBundleHash)
	if w.Force {
		expContent, expBundle = "", ""
	} else if expContent == "" && expBundle == "" {
		expContent = ClientReportNoPriorHash
	}
	if r.TaskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	r = normalizeClientReport(r)
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	// Serialize concurrent report writes for the same task even when no row exists yet.
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(741901, $1::int)`, int32(r.TaskID)); err != nil {
		return nil, err
	}

	var (
		cur       re.ClientReport
		assetsRaw []byte
	)
	scanErr := tx.QueryRow(`
SELECT task_id, language, title, markdown, approved_assets, updated_by, updated_at
FROM re_client_reports
WHERE task_id = $1
FOR UPDATE`, r.TaskID).Scan(&cur.TaskID, &cur.Language, &cur.Title, &cur.Markdown, &assetsRaw, &cur.UpdatedBy, &cur.UpdatedAt)

	switch {
	case errors.Is(scanErr, sql.ErrNoRows):
		if (expContent != "" && expContent != ClientReportNoPriorHash) || (expBundle != "" && expBundle != ClientReportNoPriorHash) {
			exp := expBundle
			if exp == "" {
				exp = expContent
			}
			return nil, &ErrClientReportConflict{ExpectedHash: exp, Current: nil}
		}
	case scanErr != nil:
		return nil, scanErr
	default:
		cur.ApprovedAssets = unmarshalApprovedAssets(assetsRaw)
		populateClientReportHashes(&cur)
		if expContent == ClientReportNoPriorHash || expBundle == ClientReportNoPriorHash {
			return nil, &ErrClientReportConflict{ExpectedHash: ClientReportNoPriorHash, Current: &cur}
		}
		if expContent != "" && cur.ContentHash != expContent {
			return nil, &ErrClientReportConflict{ExpectedHash: expContent, Current: &cur}
		}
		if expBundle != "" && cur.BundleHash != expBundle {
			return nil, &ErrClientReportConflict{ExpectedHash: expBundle, Current: &cur}
		}
	}

	// nil means omitted (e.g. a title-only edit). An explicit empty map clears the pins.
	if r.ApprovedAssets == nil {
		r.ApprovedAssets = cur.ApprovedAssets
	} else if len(r.ApprovedAssets) > 0 && len(normalizeApprovedAssets(r.ApprovedAssets)) != len(r.ApprovedAssets) {
		return nil, errors.New("invalid report asset digest or name")
	}
	r.ApprovedAssets = normalizeApprovedAssets(r.ApprovedAssets)
	if err := w.checkAssets(cur.ApprovedAssets, r.ApprovedAssets); err != nil {
		return nil, err
	}

	if err := tx.QueryRow(`
INSERT INTO re_client_reports(task_id, language, title, markdown, approved_assets, updated_by)
VALUES ($1, $2, $3, $4, $5::jsonb, $6)
ON CONFLICT (task_id) DO UPDATE SET
    language = EXCLUDED.language,
    title = EXCLUDED.title,
    markdown = EXCLUDED.markdown,
    approved_assets = EXCLUDED.approved_assets,
    updated_by = EXCLUDED.updated_by
RETURNING updated_at`,
		r.TaskID, r.Language, r.Title, r.Markdown, string(marshalApprovedAssets(r.ApprovedAssets)), r.UpdatedBy,
	).Scan(&r.UpdatedAt); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	populateClientReportHashes(&r)
	return &r, nil
}
