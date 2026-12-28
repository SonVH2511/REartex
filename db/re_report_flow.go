package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/re"
)

// GetREReportFlowGraph returns the decoupled Report Flow record (if created)
// along with its cached SVG and live drift status compared against Execution Flow.
func (d *DB) GetREReportFlowGraph(taskID int64) (*re.ReportFlowRecord, string, error) {
	rec, svg, _, err := d.readReportFlows(taskID, false)
	return rec, svg, err
}

// LoadREReportFlows also returns the execution graph used for drift detection.
// Callers needing both graphs must use this same version for fallback and metadata.
func (d *DB) LoadREReportFlows(taskID int64) (*re.ReportFlowRecord, string, *re.FlowGraph, error) {
	return d.readReportFlows(taskID, true)
}

func (d *DB) readReportFlows(taskID int64, needExecution bool) (*re.ReportFlowRecord, string, *re.FlowGraph, error) {
	rec, svg, err := readReportFlowRecord(d, taskID)
	if err != nil || (rec == nil && !needExecution) {
		return rec, svg, nil, err
	}
	execFG, _, err := d.GetREFlowGraph(taskID)
	if err != nil {
		return nil, "", nil, err
	}
	if rec != nil && execFG != nil && len(execFG.Stages) > 0 {
		rec.CurrentExecutionHash = re.ComputeFlowGraphHash(*execFG)
		rec.SourceChanged = rec.SourceExecutionHash != "" && rec.CurrentExecutionHash != "" && rec.SourceExecutionHash != rec.CurrentExecutionHash
	}
	return rec, svg, execFG, nil
}

type flowQueryer interface {
	QueryRow(string, ...any) *sql.Row
}

func readReportFlowRecord(d flowQueryer, taskID int64) (*re.ReportFlowRecord, string, error) {
	var (
		title      string
		layout     string
		rawJSON    []byte
		svgCache   string
		sourceHash string
		seededAt   sql.NullTime
		updatedBy  string
		updatedAt  sql.NullTime
	)
	err := d.QueryRow(`
SELECT title, layout, graph_json, svg_cache, source_execution_hash, seeded_at, updated_by, updated_at
FROM re_report_flow_graphs
WHERE task_id = $1`, taskID).Scan(
		&title, &layout, &rawJSON, &svgCache, &sourceHash, &seededAt, &updatedBy, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var fg re.FlowGraph
	if len(rawJSON) > 0 {
		if err := json.Unmarshal(rawJSON, &fg); err != nil {
			return nil, "", fmt.Errorf("decode report flow: %w", err)
		}
	}
	fg.TaskID = taskID
	if fg.Title == "" {
		fg.Title = title
	}
	if fg.Layout == "" {
		fg.Layout = layout
	}
	if updatedAt.Valid {
		fg.UpdatedAt = updatedAt.Time
	}

	rec := &re.ReportFlowRecord{
		Graph:               fg,
		Revision:            fg.UpdatedAt.UTC().Format(time.RFC3339Nano),
		SourceExecutionHash: strings.TrimSpace(sourceHash),
		UpdatedBy:           updatedBy,
		UpdatedAt:           fg.UpdatedAt,
		Topology:            re.InspectFlowGraphTopology(fg),
		IsCustomDiagram:     re.IsCustomFlowSVG(svgCache),
		CustomDiagramFormat: re.CustomFlowDiagramFormat(svgCache),
	}
	if seededAt.Valid {
		ts := seededAt.Time
		rec.SeededAt = &ts
	}
	return rec, svgCache, nil
}

// SaveREReportFlowOptions controls optional provenance metadata updates when
// saving a decoupled Report Flow.
type SaveREReportFlowOptions struct {
	UpdatedBy             string
	ExpectedRevision      string     // "new" for create-only, or the revision returned by the last read
	ExpectedExecutionHash string     // the version seen by the person acknowledging or seeding
	SourceExecutionHash   *string    // nil = preserve existing source_execution_hash
	SeededAt              *time.Time // nil = preserve existing seeded_at
	AcknowledgeSourceHash bool       // true = update source_execution_hash to current Execution Flow hash without altering edits
}

// SaveREReportFlowGraph validates and persists the decoupled Report Flow record
// without touching Binary Topology's re_flow_graphs table.
func (d *DB) SaveREReportFlowGraph(taskID int64, fg re.FlowGraph, svgCache string, opts SaveREReportFlowOptions) (*re.ReportFlowRecord, error) {
	if taskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	// A round-tripped graph carries the original timestamp. Otherwise the
	// caller must explicitly supply the revision for an existing flow.
	if opts.ExpectedRevision == "" && !fg.UpdatedAt.IsZero() {
		opts.ExpectedRevision = fg.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}
	if opts.AcknowledgeSourceHash {
		rec, _, err := d.AcknowledgeREReportFlow(taskID, opts)
		return rec, err
	}
	fg.TaskID = taskID
	if strings.TrimSpace(fg.Layout) == "" {
		fg.Layout = "auto_branched"
	}
	if fg.Stages == nil {
		fg.Stages = []re.FlowStage{}
	}
	if fg.Edges == nil {
		fg.Edges = []re.FlowEdge{}
	}
	if fg.Capabilities == nil {
		fg.Capabilities = []re.FlowCapability{}
	}
	stageIDs := make(map[string]bool, len(fg.Stages))
	for i := range fg.Stages {
		fg.Stages[i].ID = strings.TrimSpace(fg.Stages[i].ID)
		if fg.Stages[i].ID == "" {
			return nil, fmt.Errorf("stage[%d] id is required", i)
		}
		if stageIDs[fg.Stages[i].ID] {
			return nil, fmt.Errorf("duplicate stage id %q", fg.Stages[i].ID)
		}
		stageIDs[fg.Stages[i].ID] = true
		fg.Stages[i].Status = normalizeFlowStatus(fg.Stages[i].Status)
		fg.Stages[i].EvidenceRefs = cleanEvidenceRefList(fg.Stages[i].EvidenceRefs)
		fg.Stages[i].Zone = strings.TrimSpace(fg.Stages[i].Zone)
	}
	for i := range fg.Edges {
		fg.Edges[i].From = strings.TrimSpace(fg.Edges[i].From)
		fg.Edges[i].To = strings.TrimSpace(fg.Edges[i].To)
		if !stageIDs[fg.Edges[i].From] || !stageIDs[fg.Edges[i].To] {
			return nil, fmt.Errorf("edge[%d] (%s -> %s) references unknown stage id", i, fg.Edges[i].From, fg.Edges[i].To)
		}
		fg.Edges[i].Status = normalizeFlowStatus(fg.Edges[i].Status)
		fg.Edges[i].EvidenceRefs = cleanEvidenceRefList(fg.Edges[i].EvidenceRefs)
	}

	raw, err := json.Marshal(fg)
	if err != nil {
		return nil, err
	}
	rec, _, err := d.writeReportFlow(taskID, opts, func(tx *sql.Tx, updatedBy, _ string) error {
		_, err := tx.Exec(`
INSERT INTO re_report_flow_graphs(task_id, title, layout, graph_json, svg_cache, source_execution_hash, seeded_at, updated_by, updated_at)
VALUES ($1, $2, $3, $4, $5, COALESCE($6::text, ''), $7, $8, clock_timestamp())
ON CONFLICT (task_id) DO UPDATE SET
    title = EXCLUDED.title, layout = EXCLUDED.layout, graph_json = EXCLUDED.graph_json,
    svg_cache = EXCLUDED.svg_cache, updated_by = EXCLUDED.updated_by,
    source_execution_hash = COALESCE($6::text, re_report_flow_graphs.source_execution_hash),
    seeded_at = COALESCE($7, re_report_flow_graphs.seeded_at),
    updated_at = GREATEST(clock_timestamp(), re_report_flow_graphs.updated_at + interval '1 microsecond')`,
			taskID, strings.TrimSpace(fg.Title), fg.Layout, raw, svgCache, opts.SourceExecutionHash, opts.SeededAt, updatedBy)
		return err
	})
	return rec, err
}

var ErrReportFlowConflict = errors.New("Report Flow or Execution Flow changed. Reload and compare your edits before saving")

// AcknowledgeREReportFlow never parses a draft or writes graph_json or svg_cache.
func (d *DB) AcknowledgeREReportFlow(taskID int64, opts SaveREReportFlowOptions) (*re.ReportFlowRecord, string, error) {
	return d.writeReportFlow(taskID, opts, func(tx *sql.Tx, updatedBy, currentHash string) error {
		if currentHash == "" || opts.ExpectedExecutionHash == "" {
			return ErrReportFlowConflict
		}
		result, err := tx.Exec(`UPDATE re_report_flow_graphs
SET source_execution_hash = $2, updated_by = $3,
    updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond')
WHERE task_id = $1`, taskID, currentHash, updatedBy)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err == nil && n != 1 {
			return ErrReportFlowConflict
		}
		return err
	})
}

// Serialize even the first insert (there is no report row to lock yet). Read
// the response before committing so it cannot include a later writer's SVG.
func (d *DB) writeReportFlow(taskID int64, opts SaveREReportFlowOptions, write func(*sql.Tx, string, string) error) (*re.ReportFlowRecord, string, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR NO KEY UPDATE`, taskID).Scan(&id); err != nil {
		return nil, "", err
	}
	var stamp time.Time
	err = tx.QueryRow(`SELECT updated_at FROM re_report_flow_graphs WHERE task_id=$1 FOR UPDATE`, taskID).Scan(&stamp)
	revision := "new"
	if err == nil {
		revision = stamp.UTC().Format(time.RFC3339Nano)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	if opts.ExpectedRevision == "" {
		opts.ExpectedRevision = "new"
	}
	if revision != opts.ExpectedRevision {
		return nil, "", ErrReportFlowConflict
	}
	execFG, _, err := readExecutionFlow(tx, taskID, true)
	if err != nil {
		return nil, "", err
	}
	currentHash := ""
	if execFG != nil && len(execFG.Stages) > 0 {
		currentHash = re.ComputeFlowGraphHash(*execFG)
	}
	if (opts.ExpectedExecutionHash != "" && currentHash != opts.ExpectedExecutionHash) ||
		(opts.SourceExecutionHash != nil && currentHash != *opts.SourceExecutionHash) {
		return nil, "", ErrReportFlowConflict
	}
	updatedBy := strings.TrimSpace(opts.UpdatedBy)
	if updatedBy == "" {
		updatedBy = "analyst"
	}
	if err := write(tx, updatedBy, currentHash); err != nil {
		return nil, "", err
	}
	rec, svg, err := readReportFlowRecord(tx, taskID)
	if err != nil {
		return nil, "", err
	}
	if rec == nil {
		return nil, "", sql.ErrNoRows
	}
	rec.CurrentExecutionHash = currentHash
	rec.SourceChanged = rec.SourceExecutionHash != "" && currentHash != "" && rec.SourceExecutionHash != currentHash
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	return rec, svg, nil
}
