package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
	actool "github.com/Autumn-27/norma/tool"
)

// TestREP1EntryPoints_PG_HandoffAndCheckpointLockAndPlannerDedup exercises all three
// Astra P1 acceptance criteria through the real PostgreSQL store and HTTP handlers:
//  1. Planner waiting/blocked record_fact tool in REPlannerTools() deduplicates across
//     consecutive heartbeats with the same missing prerequisite while keeping goal open.
//  2. HTTP GET /api/tasks/{id}/brain/handoff (JSON & Markdown) preserves oldest open goal,
//     oldest running/open intents, and oldest math_model/dead_end behind 100+ met goals,
//     200+ done intents, and 200+ normal facts; excludes blocked/exhausted/stopped/deleted
//     from open_intents; paginates independently; and GET /brain/activity/{aid} preserves
//     tool_use_id, summary, and metadata.
//  3. HTTP POST /api/tasks/{id}/re/solve returns 409 Conflict while an async solver job
//     holds the same checkpoint_key, and succeeds (200 OK) once the async job is cancelled.
func TestREP1EntryPoints_PG_HandoffAndCheckpointLockAndPlannerDedup(t *testing.T) {
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
		t.Fatalf("db.Open: %v", err)
	}
	defer pg.Close()

	td := t.TempDir()
	blobs := re.NewBlobStore(filepath.Join(td, "artifacts"))
	taskRow, err := pg.CreateTaskWithOptions("E2E P1 Handoff Fixture", "Recover verified flag from offline sample", db.TaskCreateOptions{
		Name:   "E2E P1 Fixture",
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskRow.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, taskRow.ExplorationID)
	})

	store := pg.Exploration(taskRow.ExplorationID)
	liveTask := &Task{
		ID:        strconv.FormatInt(taskRow.ID, 10),
		ExpID:     taskRow.ExplorationID,
		Name:      taskRow.Name,
		Domain:    re.DomainRE,
		REProfile: (re.Profile{}).Normalized(),
		Goal:      taskRow.Goal,
		Store:     store,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{
		ctx: ctx,
		m: &Manager{
			pg:      pg,
			dir:     td,
			reBlobs: blobs,
			tasks:   map[string]*Task{liveTask.ID: liveTask},
		},
	}

	// ---- P1 #1: RE planner record_fact idempotent dedup across 2 heartbeats ----
	ts := agent.NewToolSet(store, "planner")
	ts.SetTaskID(taskRow.ID)
	ts.SetDomain(re.DomainRE, (re.Profile{}).Normalized(), pg, blobs)
	var rfNameFound bool
	var callRecordFact func(raw string) (string, bool)
	for _, tl := range ts.REPlannerTools() {
		if tl.Name() == "record_fact" {
			rfNameFound = true
			toolCopy := tl
			callRecordFact = func(raw string) (string, bool) {
				res, cErr := toolCopy.Call(context.Background(), json.RawMessage(raw), nil)
				if cErr != nil {
					t.Fatalf("record_fact call err: %v", cErr)
				}
				var sb strings.Builder
				for _, blk := range res.Content {
					sb.WriteString(blk.Text)
				}
				return sb.String(), res.IsError
			}
			break
		}
	}
	if !rfNameFound {
		t.Fatalf("record_fact missing from REPlannerTools()")
	}
	waitPayload := `{"facts":[{"fact_type":"observation","source":"inference","confidence":"inferred","summary":"Waiting for missing libhelper.so artifact before verifying stage 2","detail":"Resume condition: attach libhelper.so to run discriminating probe on check_stage2"}]}`
	out1, isErr1 := callRecordFact(waitPayload)
	out2, isErr2 := callRecordFact(waitPayload)
	if isErr1 || isErr2 {
		t.Fatalf("planner record_fact returned error: out1=%q (%v), out2=%q (%v)", out1, isErr1, out2, isErr2)
	}
	var r1, r2 struct {
		IDs []int64 `json:"ids"`
	}
	if json.Unmarshal([]byte(out1), &r1) != nil || json.Unmarshal([]byte(out2), &r2) != nil || len(r1.IDs) != 1 || len(r2.IDs) != 1 {
		t.Fatalf("unexpected record_fact outputs: %q vs %q", out1, out2)
	}
	if r1.IDs[0] != r2.IDs[0] {
		t.Fatalf("consecutive planner heartbeats created duplicate waiting facts: %d vs %d", r1.IDs[0], r2.IDs[0])
	}

	// Changing math_model structured values or model_ref with identical summary/detail
	// MUST create a distinct revision row (never silently swallowed by waiting-fact dedup).
	m4Payload := `{"facts":[{"fact_type":"math_model","source":"inference","confidence":"inferred","summary":"Stage observation width model","detail":"Updated per stage spec","model_ref":"version-4","structured":{"width":4}}]}`
	m8Payload := `{"facts":[{"fact_type":"math_model","source":"inference","confidence":"inferred","summary":"Stage observation width model","detail":"Updated per stage spec","model_ref":"version-8","structured":{"width":8}}]}`
	mo1, me1 := callRecordFact(m4Payload)
	mo2, me2 := callRecordFact(m8Payload)
	if me1 || me2 {
		t.Fatalf("planner math_model record_fact failed: %q (%v) / %q (%v)", mo1, me1, mo2, me2)
	}
	var mr1, mr2 struct {
		IDs []int64 `json:"ids"`
	}
	if json.Unmarshal([]byte(mo1), &mr1) != nil || json.Unmarshal([]byte(mo2), &mr2) != nil || len(mr1.IDs) != 1 || len(mr2.IDs) != 1 {
		t.Fatalf("unexpected math_model record_fact outputs: %q / %q", mo1, mo2)
	}
	if mr1.IDs[0] == mr2.IDs[0] {
		t.Fatalf("planner dedup swallowed math_model revision: both returned fact ID %d", mr1.IDs[0])
	}
	revNode, err := store.GetNode(mr2.IDs[0])
	if err != nil || revNode == nil {
		t.Fatalf("GetNode(%d): %v", mr2.IDs[0], err)
	}
	var revPay map[string]any
	if err := json.Unmarshal(revNode.Payload, &revPay); err != nil {
		t.Fatalf("unmarshal revNode: %v", err)
	}
	stMap, _ := revPay["structured"].(map[string]any)
	if revPay["model_ref"] != "version-8" || stMap["width"] != float64(8) {
		t.Fatalf("math_model revision lost updated fields: payload=%s", string(revNode.Payload))
	}
	// Changing evidence on an observation with the same summary/detail must also create a new fact.
	obsChanged := `{"facts":[{"fact_type":"observation","source":"inference","confidence":"inferred","summary":"Waiting for missing libhelper.so artifact before verifying stage 2","detail":"Resume condition: attach libhelper.so to run discriminating probe on check_stage2","evidence":"new xref at 0x401234"}]}`
	ocOut, ocErr := callRecordFact(obsChanged)
	if ocErr {
		t.Fatalf("obsChanged error: %q", ocOut)
	}
	var ocr struct {
		IDs []int64 `json:"ids"`
	}
	_ = json.Unmarshal([]byte(ocOut), &ocr)
	if len(ocr.IDs) != 1 || ocr.IDs[0] == r1.IDs[0] {
		t.Fatalf("observation with changed evidence was wrongly deduplicated against %d: %q", r1.IDs[0], ocOut)
	}

	// ---- P1 #2: Handoff HTTP JSON & Markdown + ActivityByIDs metadata ----
	oldestOpenGoalID, err := store.AddNode(db.KindGoal, map[string]any{"text": "Oldest open RE goal"}, 10, "open", "planner", nil)
	if err != nil {
		t.Fatalf("add open goal: %v", err)
	}
	for i := 0; i < 105; i++ {
		if _, err := store.AddNode(db.KindGoal, map[string]any{"text": fmt.Sprintf("Settled goal #%d", i)}, 1, "met", "planner", nil); err != nil {
			t.Fatalf("add met goal %d: %v", i, err)
		}
	}

	oldestRunningID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "Oldest still-running crypto intent"}, 8, "running", "planner", nil)
	if err != nil {
		t.Fatalf("add running intent: %v", err)
	}
	oldestOpenIntentID, err := store.AddNode(db.KindIntent, map[string]any{"summary": "Oldest open queued intent"}, 7, "open", "planner", nil)
	if err != nil {
		t.Fatalf("add open intent: %v", err)
	}
	for i := 0; i < 205; i++ {
		if _, err := store.AddNode(db.KindIntent, map[string]any{"summary": fmt.Sprintf("Finished intent #%d", i)}, 5, "done", "planner", nil); err != nil {
			t.Fatalf("add done intent %d: %v", i, err)
		}
	}
	for _, st := range []string{"blocked", "exhausted", "stopped", "deleted"} {
		if _, err := store.AddNode(db.KindIntent, map[string]any{"summary": "Inactive intent " + st}, 5, st, "planner", nil); err != nil {
			t.Fatalf("add %s intent: %v", st, err)
		}
	}

	actID, err := store.AppendActivity(db.Activity{
		Worker:    "external-brain",
		Kind:      "tool_result",
		Tool:      "re_python_solve",
		ToolUseID: "pysolve_e2e_42",
		IsError:   false,
		Summary:   "Verified 4-limb model on 4 vectors",
		Detail:    "ALL 4 VECTORS PASSED",
		Metadata:  json.RawMessage(`{"execution_origin":"backend_executed","exit_code":0}`),
	})
	if err != nil {
		t.Fatalf("AppendActivity: %v", err)
	}
	modelFactID, err := store.AddNode(db.KindFact, map[string]any{
		"fact_type":              "math_model",
		"summary":                "Oldest verified math model",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "verified_activity",
		"provenance_activity_id": actID,
		"structured":             map[string]any{"domain": "32 raw bytes"},
	}, 5, "confirmed", "external-brain", nil)
	if err != nil {
		t.Fatalf("add math_model fact: %v", err)
	}
	deadEndFactID, err := store.AddNode(db.KindFact, map[string]any{
		"fact_type":        "dead_end",
		"summary":          "Oldest scoped dead end [0, 100k)",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "verified_activity",
		"execution_origin": re.ExecOriginBackend,
		"scope":            map[string]any{"range": "0..100000"},
	}, 5, "confirmed", "external-brain", nil)
	if err != nil {
		t.Fatalf("add dead_end fact: %v", err)
	}
	for i := 0; i < 205; i++ {
		if _, err := store.AddNode(db.KindFact, map[string]any{"summary": fmt.Sprintf("Routine fact #%d", i)}, 5, "confirmed", "work#1", nil); err != nil {
			t.Fatalf("add normal fact %d: %v", i, err)
		}
	}

	// Hit HTTP GET /api/tasks/{id}/brain/handoff (JSON)
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+liveTask.ID+"/brain/handoff", nil)
	req.SetPathValue("id", liveTask.ID)
	rec := httptest.NewRecorder()
	s.brainHandoff(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("brainHandoff JSON status=%d body=%s", rec.Code, rec.Body.String())
	}
	var hp handoffPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &hp); err != nil {
		t.Fatalf("decode handoffPayload: %v", err)
	}
	if hp.Counts["open_goals"] != 1 {
		t.Fatalf("expected open_goals=1, got %d", hp.Counts["open_goals"])
	}
	foundOpenGoal := false
	for _, g := range hp.Goals {
		if g.ID == oldestOpenGoalID && g.State == "open" {
			foundOpenGoal = true
		}
	}
	if !foundOpenGoal {
		t.Fatalf("oldest open goal #%d missing from HTTP handoff after 105 newer met goals", oldestOpenGoalID)
	}
	if len(hp.OpenIntents) != 2 || hp.OpenIntents[0].ID != oldestRunningID || hp.OpenIntents[1].ID != oldestOpenIntentID {
		t.Fatalf("open_intents must contain ONLY active open/running (#%d,#%d), got %+v", oldestRunningID, oldestOpenIntentID, hp.OpenIntents)
	}
	if len(hp.InactiveIntents) != 4 {
		t.Fatalf("expected 4 inactive_intents (blocked/exhausted/stopped/deleted), got %+v", hp.InactiveIntents)
	}
	foundModel := false
	for _, m := range hp.MathModels {
		if m.ID == modelFactID && m.ExecutionOrigin == re.ExecOriginBackend {
			foundModel = true
		}
	}
	if !foundModel {
		t.Fatalf("oldest math_model #%d missing or wrong origin after 205 normal facts: %+v", modelFactID, hp.MathModels)
	}
	foundDeadEnd := false
	for _, d := range hp.DeadEnds {
		if d.ID == deadEndFactID {
			foundDeadEnd = true
		}
	}
	if !foundDeadEnd {
		t.Fatalf("oldest dead_end #%d missing after 205 normal facts: %+v", deadEndFactID, hp.DeadEnds)
	}
	if hp.Pagination["intents_truncated"] != true || hp.Pagination["facts_truncated"] != true {
		t.Fatalf("expected intents_truncated and facts_truncated, got %+v", hp.Pagination)
	}
	nextIntentCursor, _ := hp.Pagination["next_before_intent_id"].(float64)
	if int64(nextIntentCursor) <= oldestOpenIntentID {
		t.Fatalf("next_before_intent_id (%v) must point to paged history, not pinned active intent #%d", nextIntentCursor, oldestOpenIntentID)
	}

	// Hit HTTP GET /api/tasks/{id}/brain/handoff?format=markdown
	mdReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+liveTask.ID+"/brain/handoff?format=markdown", nil)
	mdReq.SetPathValue("id", liveTask.ID)
	mdRec := httptest.NewRecorder()
	s.brainHandoff(mdRec, mdReq)
	if mdRec.Code != http.StatusOK {
		t.Fatalf("brainHandoff markdown status=%d", mdRec.Code)
	}
	md := mdRec.Body.String()
	for _, want := range []string{
		"Oldest open RE goal",
		"Oldest still-running crypto intent",
		"Oldest verified math model",
		"### Blocked / Stopped / Other Inactive Intents",
		"?before_intent_id=",
		"?before_fact_id=",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("HTTP markdown handoff missing %q", want)
		}
	}

	// Hit HTTP GET /api/tasks/{id}/brain/activity/{aid} -> verify tool_use_id & metadata preserved!
	actReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%s/brain/activity/%d", liveTask.ID, actID), nil)
	actReq.SetPathValue("id", liveTask.ID)
	actReq.SetPathValue("aid", strconv.FormatInt(actID, 10))
	actRec := httptest.NewRecorder()
	s.brainGetActivity(actRec, actReq)
	if actRec.Code != http.StatusOK {
		t.Fatalf("brainGetActivity status=%d body=%s", actRec.Code, actRec.Body.String())
	}
	var actResp struct {
		Activity db.Activity `json:"activity"`
	}
	if err := json.Unmarshal(actRec.Body.Bytes(), &actResp); err != nil {
		t.Fatalf("decode activity response: %v", err)
	}
	if actResp.Activity.ToolUseID != "pysolve_e2e_42" || !strings.Contains(string(actResp.Activity.Metadata), "backend_executed") {
		t.Fatalf("brainGetActivity dropped tool_use_id or metadata: %+v rawMeta=%s", actResp.Activity, string(actResp.Activity.Metadata))
	}

	// ---- P1 #3: HTTP sync solver returns 409 Conflict while async job holds checkpoint_key ----
	if _, err := re.FindPythonInterpreter(); err == nil {
		jAsync, err := s.reSolverJobs().Start(re.StartSolverJobRequest{
			TaskID:        taskRow.ID,
			CheckpointKey: "e2e_http_cp",
			Timeout:       20 * time.Second,
			Script:        "import time\ntime.sleep(10)\n",
		}, nil)
		if err != nil {
			t.Fatalf("start async job: %v", err)
		}
		defer func() { _, _ = s.reSolverJobs().Cancel(taskRow.ID, jAsync.ID) }()

		solveBody := `{"script":"print('SYNC_OK')","checkpoint_key":"e2e_http_cp","timeout_seconds":10}`
		syncReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+liveTask.ID+"/re/solve", bytes.NewBufferString(solveBody))
		syncReq.SetPathValue("id", liveTask.ID)
		syncRec := httptest.NewRecorder()
		s.reRunPythonSolve(syncRec, syncReq)
		if syncRec.Code != http.StatusConflict {
			t.Fatalf("expected HTTP 409 Conflict when sync /re/solve collides with running async checkpoint_key, got %d: %s", syncRec.Code, syncRec.Body.String())
		}

		// Cancel async job -> sync /re/solve on the same checkpoint_key now succeeds (200 OK).
		if _, err := s.reSolverJobs().Cancel(taskRow.ID, jAsync.ID); err != nil {
			t.Fatalf("cancel async job: %v", err)
		}
		syncReq2 := httptest.NewRequest(http.MethodPost, "/api/tasks/"+liveTask.ID+"/re/solve", bytes.NewBufferString(solveBody))
		syncReq2.SetPathValue("id", liveTask.ID)
		syncRec2 := httptest.NewRecorder()
		s.reRunPythonSolve(syncRec2, syncReq2)
		if syncRec2.Code != http.StatusOK || !strings.Contains(syncRec2.Body.String(), "SYNC_OK") {
			t.Fatalf("expected HTTP 200 OK after async cancel, got %d: %s", syncRec2.Code, syncRec2.Body.String())
		}

		// ---- P1 #4: /re/solve auto-promotes scripts exceeding wait_seconds to background job (HTTP 202) instead of killing them ----
		promoBody := `{"script":"import time\nprint('PROMO_START', flush=True)\ntime.sleep(2.5)\nprint('PROMO_DONE', flush=True)\n","checkpoint_key":"e2e_autopromo","wait_seconds":1,"timeout_seconds":30}`
		promoReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+liveTask.ID+"/re/solve", bytes.NewBufferString(promoBody))
		promoReq.SetPathValue("id", liveTask.ID)
		promoRec := httptest.NewRecorder()
		s.reRunPythonSolve(promoRec, promoReq)
		if promoRec.Code != http.StatusAccepted {
			t.Fatalf("expected HTTP 202 Accepted on auto-promote, got %d: %s", promoRec.Code, promoRec.Body.String())
		}
		var promoResp struct {
			Promoted bool   `json:"promoted"`
			Status   string `json:"status"`
			JobID    string `json:"job_id"`
		}
		if err := json.Unmarshal(promoRec.Body.Bytes(), &promoResp); err != nil {
			t.Fatalf("decode auto-promote response: %v", err)
		}
		if !promoResp.Promoted || promoResp.Status != re.SolverJobStatusRunning || promoResp.JobID == "" {
			t.Fatalf("unexpected auto-promote payload: %+v raw=%s", promoResp, promoRec.Body.String())
		}
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer waitCancel()
		donePromo, err := s.reSolverJobs().Wait(waitCtx, taskRow.ID, promoResp.JobID)
		if err != nil {
			t.Fatalf("wait for auto-promoted job %s: %v", promoResp.JobID, err)
		}
		if donePromo.Status != re.SolverJobStatusCompleted || !strings.Contains(donePromo.StdoutTail, "PROMO_DONE") || donePromo.ResultActivityID <= 0 {
			t.Fatalf("auto-promoted job did not complete cleanly: %+v", donePromo)
		}
	}
}

// TestRETaskScopedImportHTTP_AndAddGoalKeepPaused_PG verifies via real PostgreSQL + HTTP:
//  1. POST /api/tasks/{id}/re/artifacts/{aid}/import (Rizin aflj with 2 funcs + 1 callref)
//     and internal tool re_import_analysis preserve BOTH symbols and xrefs strictly within
//     the importing task, isolate sibling tasks sharing the same SHA-256 (0 symbols / 0 xrefs),
//     and stay idempotent (1 xref) on repeated imports.
//  2. POST /api/tasks/{id}/goals with keep_paused=true (JSON or ?keep_paused=1) adds the goal
//     to a paused task WITHOUT reviving/unpausing the internal engine or spawning intents.
func TestRETaskScopedImportHTTP_AndAddGoalKeepPaused_PG(t *testing.T) {
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
		t.Fatalf("db.Open: %v", err)
	}
	defer pg.Close()

	td := t.TempDir()
	blobs := re.NewBlobStore(filepath.Join(td, "artifacts"))
	rowA, err := pg.CreateTaskWithOptions("Task A import", "Analyze shared sample A", db.TaskCreateOptions{
		Name:   "Import Iso A",
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatalf("create taskA: %v", err)
	}
	rowB, err := pg.CreateTaskWithOptions("Task B import", "Analyze shared sample B", db.TaskCreateOptions{
		Name:   "Import Iso B",
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatalf("create taskB: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id IN ($1,$2)`, rowA.ID, rowB.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id IN ($1,$2)`, rowA.ExplorationID, rowB.ExplorationID)
	})

	raw := []byte("REARTEX-HTTP-RIZIN-IMPORT-SHARED-SAMPLE")
	sum := sha256.Sum256(raw)
	insp := &re.InspectionResult{
		Artifact: re.Artifact{
			SHA256:   hex.EncodeToString(sum[:]),
			Size:     int64(len(raw)),
			Filename: "shared_rizin.bin",
			Format:   "elf",
		},
	}
	artA, err := pg.UpsertREArtifact(insp, rowA.ID, "primary", "test", nil)
	if err != nil {
		t.Fatalf("UpsertREArtifact A: %v", err)
	}
	artB, err := pg.UpsertREArtifact(insp, rowB.ID, "primary", "test", nil)
	if err != nil {
		t.Fatalf("UpsertREArtifact B: %v", err)
	}
	if artA.ID != artB.ID {
		t.Fatalf("expected shared artifact_id, got %d vs %d", artA.ID, artB.ID)
	}
	aidStr := strconv.FormatInt(artA.ID, 10)

	storeA := pg.Exploration(rowA.ExplorationID)
	storeB := pg.Exploration(rowB.ExplorationID)
	liveA := &Task{
		ID:        strconv.FormatInt(rowA.ID, 10),
		ExpID:     rowA.ExplorationID,
		Name:      rowA.Name,
		Domain:    re.DomainRE,
		REProfile: (re.Profile{}).Normalized(),
		Goal:      rowA.Goal,
		Paused:    true,
		Store:     storeA,
	}
	liveB := &Task{
		ID:        strconv.FormatInt(rowB.ID, 10),
		ExpID:     rowB.ExplorationID,
		Name:      rowB.Name,
		Domain:    re.DomainRE,
		REProfile: (re.Profile{}).Normalized(),
		Goal:      rowB.Goal,
		Paused:    true,
		Store:     storeB,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := &Engine{}
	eng.Pause(liveA.ID, nil)
	eng.Pause(liveB.ID, nil)
	s := &Server{
		ctx:    ctx,
		engine: eng,
		m: &Manager{
			pg:      pg,
			dir:     td,
			reBlobs: blobs,
			tasks:   map[string]*Task{liveA.ID: liveA, liveB.ID: liveB},
		},
	}

	// 1. HTTP Rizin aflj import on Task A (2 functions + 1 call edge)
	rizinJSON := `[{"name":"entry_fn","offset":4198400,"size":64,"callrefs":[{"addr":4198528,"type":"CALL"}]},{"name":"check_fn","offset":4198528,"size":32}]`
	doImport := func(tid string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+tid+"/re/artifacts/"+aidStr+"/import?provider=rizin", strings.NewReader(rizinJSON))
		req.SetPathValue("id", tid)
		req.SetPathValue("aid", aidStr)
		rec := httptest.NewRecorder()
		s.reImportArtifactAnalysis(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("import task %s status=%d body=%s", tid, rec.Code, rec.Body.String())
		}
	}
	getXrefCount := func(tid string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+tid+"/re/artifacts/"+aidStr+"/xrefs", nil)
		req.SetPathValue("id", tid)
		req.SetPathValue("aid", aidStr)
		rec := httptest.NewRecorder()
		s.reListArtifactXrefs(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("xrefs task %s status=%d body=%s", tid, rec.Code, rec.Body.String())
		}
		var out struct {
			Xrefs []re.Xref `json:"xrefs"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode xrefs: %v (body=%s)", err, rec.Body.String())
		}
		return len(out.Xrefs)
	}

	doImport(liveA.ID)
	symsA, err := pg.ListRESymbols(rowA.ID, artA.ID, "", "", 100)
	if err != nil || len(symsA) != 2 {
		t.Fatalf("Task A expected 2 symbols, got %+v err=%v", symsA, err)
	}
	if got := getXrefCount(liveA.ID); got != 1 {
		t.Fatalf("Task A GET /xrefs expected 1 edge, got %d", got)
	}
	// Sibling Task B sees 0 symbols and 0 xrefs.
	symsB, err := pg.ListRESymbols(rowB.ID, artB.ID, "", "", 100)
	if err != nil || len(symsB) != 0 {
		t.Fatalf("LEAK: Task B saw symbols from Task A: %+v err=%v", symsB, err)
	}
	if got := getXrefCount(liveB.ID); got != 0 {
		t.Fatalf("LEAK: Task B GET /xrefs expected 0 edges, got %d", got)
	}
	// Re-importing same payload on Task A keeps exact edge count (1).
	doImport(liveA.ID)
	if got := getXrefCount(liveA.ID); got != 1 {
		t.Fatalf("Task A re-import expected 1 edge (no duplicates), got %d", got)
	}

	// Internal tool re_import_analysis on Task B keeps its own symbols & xref isolated from Task A.
	rizinBPath := filepath.Join(td, "rizin_b.json")
	rizinBJSON := `[{"name":"b_only_fn","offset":4202496,"size":48,"callrefs":[{"addr":4202624,"type":"CALL"}]},{"name":"b_callee","offset":4202624,"size":32}]`
	if err := os.WriteFile(rizinBPath, []byte(rizinBJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	tsB := agent.NewToolSet(storeB, "work#1")
	tsB.SetTaskID(rowB.ID)
	tsB.SetDomain(re.DomainRE, (re.Profile{}).Normalized(), pg, blobs)
	var impToolFound bool
	for _, tl := range tsB.REWorkerTools() {
		if tl.Name() == "re_import_analysis" {
			impToolFound = true
			inBytes, _ := json.Marshal(map[string]any{
				"artifact_id": artB.ID,
				"provider":    "rizin",
				"path":        "rizin_b.json",
			})
			res, cErr := tl.Call(context.Background(), inBytes, &actool.ToolContext{WorkingDir: td})
			if cErr != nil || res.IsError {
				t.Fatalf("re_import_analysis failed: err=%v res=%+v", cErr, res)
			}
			break
		}
	}
	if !impToolFound {
		t.Fatalf("re_import_analysis tool not found in REWorkerTools()")
	}
	symsBAfter, _ := pg.ListRESymbols(rowB.ID, artB.ID, "", "", 100)
	if len(symsBAfter) != 2 || getXrefCount(liveB.ID) != 1 {
		t.Fatalf("Task B tool import expected 2 symbols / 1 xref, got %d / %d", len(symsBAfter), getXrefCount(liveB.ID))
	}
	symsAAfter, _ := pg.ListRESymbols(rowA.ID, artA.ID, "", "", 100)
	if len(symsAAfter) != 2 || getXrefCount(liveA.ID) != 1 {
		t.Fatalf("LEAK: Task B tool import polluted Task A: syms=%d xrefs=%d", len(symsAAfter), getXrefCount(liveA.ID))
	}

	// 2. POST /api/tasks/{id}/goals with keep_paused=true (JSON body & ?keep_paused=1)
	//    must persist goals while leaving the paused task strictly paused (zero revival).
	gReq1 := httptest.NewRequest(http.MethodPost, "/api/tasks/"+liveA.ID+"/goals", strings.NewReader(`{"text":"External-only benchmark goal #1","keep_paused":true}`))
	gReq1.SetPathValue("id", liveA.ID)
	gRec1 := httptest.NewRecorder()
	s.addGoal(gRec1, gReq1)
	if gRec1.Code != http.StatusOK {
		t.Fatalf("addGoal JSON keep_paused status=%d body=%s", gRec1.Code, gRec1.Body.String())
	}
	gReq2 := httptest.NewRequest(http.MethodPost, "/api/tasks/"+liveA.ID+"/goals?keep_paused=1", strings.NewReader(`{"text":"External-only benchmark goal #2"}`))
	gReq2.SetPathValue("id", liveA.ID)
	gRec2 := httptest.NewRecorder()
	s.addGoal(gRec2, gReq2)
	if gRec2.Code != http.StatusOK {
		t.Fatalf("addGoal query keep_paused=1 status=%d body=%s", gRec2.Code, gRec2.Body.String())
	}
	if !liveA.Paused || !eng.IsPaused(liveA.ID) || s.resolvedTaskStatus(liveA) != "paused" {
		t.Fatalf("addGoal(keep_paused) revived paused task: t.Paused=%v eng.IsPaused=%v status=%s", liveA.Paused, eng.IsPaused(liveA.ID), s.resolvedTaskStatus(liveA))
	}
	if active, err := storeA.HasActiveIntent(); err != nil || active {
		t.Fatalf("addGoal(keep_paused) unexpectedly created active intent: active=%v err=%v", active, err)
	}
	goalsA, err := storeA.ListByKind(db.KindGoal, 10)
	if err != nil || len(goalsA) != 2 {
		t.Fatalf("expected 2 persisted goals on paused Task A, got %d err=%v", len(goalsA), err)
	}
}

// TestREFlowNormalization_FlexVA_AndFindingEvidenceRef_PG exercises the real
// PostgreSQL + HTTP stack for all Round 9 fixes in the external-client workflow:
//  1. POST /re/artifacts/{aid}/import accepts hex string VAs in functions[]/symbols[]/xrefs[]
//  2. POST /re/annotations accepts numeric uint64 va + "body" alias
//  3. PATCH /brain/intents/{iid} normalizes "completed" -> "done"
//  4. POST /brain/facts warns when math_model lacks structured JSON & returns evidence_ref
//  5. POST /brain/findings returns finding_id, finding_node_id, evidence_ref, and accepts numeric va in artifact_bindings
//  6. GET /brain/handoff exposes finding_id + evidence_ref on findings[]
//  7. PUT /re/flow?strict=1 preserves stage "summary" -> details[], normalizes non-canonical kinds + numeric va
//     with warnings, and resolves both finding:<finding_id> and finding:<node_id> provenance refs.
func TestREFlowNormalization_FlexVA_AndFindingEvidenceRef_PG(t *testing.T) {
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
		t.Fatalf("db.Open: %v", err)
	}
	defer pg.Close()

	td := t.TempDir()
	blobs := re.NewBlobStore(filepath.Join(td, "artifacts"))
	row, err := pg.CreateTaskWithOptions("Round 9 flow/API E2E", "Verify flow normalization and flex VA", db.TaskCreateOptions{
		Name:   "Round9 E2E",
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id = $1`, row.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id = $1`, row.ExplorationID)
	})

	raw := []byte("ROUND9-FLEXVA-FLOW-TEST-BINARY")
	sum := sha256.Sum256(raw)
	if _, _, err := blobs.Put(bytes.NewReader(raw)); err != nil {
		t.Fatalf("blobs.Put: %v", err)
	}
	art, err := pg.UpsertREArtifact(&re.InspectionResult{
		Artifact: re.Artifact{
			Filename: "sample.bin",
			SHA256:   hex.EncodeToString(sum[:]),
			Size:     int64(len(raw)),
			Format:   "raw-binary",
		},
	}, row.ID, "primary", "test", nil)
	if err != nil {
		t.Fatalf("upsert artifact: %v", err)
	}

	store := pg.Exploration(row.ExplorationID)
	live := &Task{
		ID:        strconv.FormatInt(row.ID, 10),
		ExpID:     row.ExplorationID,
		Name:      row.Name,
		Domain:    re.DomainRE,
		REProfile: (re.Profile{}).Normalized(),
		Goal:      row.Goal,
		Status:    "paused",
		Paused:    true,
		Store:     store,
	}
	s := &Server{
		m: &Manager{
			pg:      pg,
			dir:     td,
			reBlobs: blobs,
			tasks:   map[string]*Task{live.ID: live},
		},
	}

	// 1. Import with hex-string VAs in functions[], symbols[], xrefs[]
	impBody := `{
		"provider": "external-static",
		"functions": [{"name": "checker_entry", "va": "0x140002FA0", "size": "0x80"}],
		"symbols": [{"name": "target_tbl", "kind": "data", "va": "0x1406C2690"}],
		"xrefs": [{"from_symbol": "checker_entry", "from_va": "0x140002FA0", "to_symbol": "target_tbl", "to_va": "0x1406C2690", "kind": "data_read"}]
	}`
	impReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/tasks/%s/re/artifacts/%d/import", live.ID, art.ID), strings.NewReader(impBody))
	impReq.SetPathValue("id", live.ID)
	impReq.SetPathValue("aid", strconv.FormatInt(art.ID, 10))
	impRec := httptest.NewRecorder()
	s.reImportArtifactAnalysis(impRec, impReq)
	if impRec.Code != http.StatusCreated {
		t.Fatalf("import hex VA status=%d body=%s", impRec.Code, impRec.Body.String())
	}

	// 2. Annotation with numeric uint64 va + "body" alias
	annBody := fmt.Sprintf(`{"artifact_id":%d,"va":5368721312,"body":"Entry parser confirmed","status":"observation"}`, art.ID)
	annReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+live.ID+"/re/annotations", strings.NewReader(annBody))
	annReq.SetPathValue("id", live.ID)
	annRec := httptest.NewRecorder()
	s.reCreateTaskAnnotation(annRec, annReq)
	if annRec.Code != http.StatusCreated {
		t.Fatalf("annotation numeric va status=%d body=%s", annRec.Code, annRec.Body.String())
	}
	var savedAnn re.Annotation
	if err := json.Unmarshal(annRec.Body.Bytes(), &savedAnn); err != nil {
		t.Fatalf("decode annotation: %v", err)
	}
	if savedAnn.VA == nil || *savedAnn.VA != 0x140002FA0 || savedAnn.Comment != "Entry parser confirmed" {
		t.Fatalf("annotation mismatch: %+v", savedAnn)
	}

	// 3. Intent update accepting "completed" -> "done"
	intID, err := store.AddIntent(map[string]any{"summary": "Phase 1"}, 5, nil, "external-brain")
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}
	uiReq := httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/tasks/%s/brain/intents/%d", live.ID, intID), strings.NewReader(`{"state":"completed","summary":"Done"}`))
	uiReq.SetPathValue("id", live.ID)
	uiReq.SetPathValue("iid", strconv.FormatInt(intID, 10))
	uiRec := httptest.NewRecorder()
	s.brainUpdateIntent(uiRec, uiReq)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("update intent completed status=%d body=%s", uiRec.Code, uiRec.Body.String())
	}
	if n, _ := store.GetNode(intID); n == nil || n.State != "done" {
		t.Fatalf("expected intent state=done, got %+v", n)
	}

	// 4. Fact (math_model without structured JSON -> warning + evidence_ref)
	fReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+live.ID+"/brain/facts", strings.NewReader(fmt.Sprintf(`{"intent_id":%d,"fact_type":"math_model","source":"inference","summary":"Unstructured model note"}`, intID)))
	fReq.SetPathValue("id", live.ID)
	fRec := httptest.NewRecorder()
	s.brainRecordFact(fRec, fReq)
	if fRec.Code != http.StatusCreated {
		t.Fatalf("record fact status=%d body=%s", fRec.Code, fRec.Body.String())
	}
	var fResp map[string]any
	_ = json.Unmarshal(fRec.Body.Bytes(), &fResp)
	if !strings.Contains(fmt.Sprint(fResp["warning"]), "structured JSON") {
		t.Fatalf("expected math_model structured JSON warning, got %+v", fResp)
	}
	factEvRef := fmt.Sprint(fResp["evidence_ref"])
	if !strings.HasPrefix(factEvRef, "fact:") {
		t.Fatalf("expected fact:<id> evidence_ref, got %q", factEvRef)
	}

	// 5. Finding with numeric va in artifact_bindings -> returns finding_id, finding_node_id, evidence_ref
	fnBody := fmt.Sprintf(`{
		"intent_id": %d,
		"vulnclass": "reverse_engineering",
		"severity": "info",
		"name": "Clean Checker Model",
		"summary": "Verified clean path checker math model",
		"artifact_bindings": [{"artifact_id": %d, "va": 5368721312, "role": "proof"}]
	}`, intID, art.ID)
	fnReq := httptest.NewRequest(http.MethodPost, "/api/tasks/"+live.ID+"/brain/findings", strings.NewReader(fnBody))
	fnReq.SetPathValue("id", live.ID)
	fnRec := httptest.NewRecorder()
	s.brainRecordFinding(fnRec, fnReq)
	if fnRec.Code != http.StatusCreated {
		t.Fatalf("record finding status=%d body=%s", fnRec.Code, fnRec.Body.String())
	}
	var fnResp struct {
		FindingID     int64  `json:"finding_id"`
		FindingNodeID int64  `json:"finding_node_id"`
		EvidenceRef   string `json:"evidence_ref"`
	}
	_ = json.Unmarshal(fnRec.Body.Bytes(), &fnResp)
	if fnResp.FindingID <= 0 || fnResp.FindingNodeID <= 0 || fnResp.EvidenceRef != fmt.Sprintf("finding:%d", fnResp.FindingID) {
		t.Fatalf("finding response mismatch: %+v", fnResp)
	}

	// 6. Handoff exposes finding_id and evidence_ref on findings[]
	hoReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+live.ID+"/brain/handoff", nil)
	hoReq.SetPathValue("id", live.ID)
	hoRec := httptest.NewRecorder()
	s.brainHandoff(hoRec, hoReq)
	if hoRec.Code != http.StatusOK {
		t.Fatalf("handoff status=%d body=%s", hoRec.Code, hoRec.Body.String())
	}
	var ho handoffPayload
	if err := json.Unmarshal(hoRec.Body.Bytes(), &ho); err != nil {
		t.Fatalf("decode handoff: %v", err)
	}
	if len(ho.Findings) != 1 || ho.Findings[0].FindingID != fnResp.FindingID || ho.Findings[0].EvidenceRef != fnResp.EvidenceRef {
		t.Fatalf("handoff findings missing finding_id/evidence_ref: %+v", ho.Findings)
	}

	// 7. PUT /re/flow?strict=1 with stage "summary", non-canonical kinds, numeric va,
	//    and referencing finding:<finding_node_id> fallback on stage 2!
	flowBody := fmt.Sprintf(`{
		"title": "Round9 Normalized Flow",
		"summary": "Entry -> Checker",
		"stages": [
			{
				"id": "s1",
				"step": 1,
				"title": "Entry",
				"kind": "entry",
				"artifact_id": %d,
				"va": 5368721312,
				"summary": "Parses 64 hex chars; passes to checker",
				"status": "confirmed",
				"evidence_refs": [%q, "annotation:%d"]
			},
			{
				"id": "s2",
				"step": 2,
				"title": "Core Crypto",
				"kind": "crypto",
				"artifact_id": %d,
				"va": "0x140067530",
				"summary": "8x8 Montgomery LCG",
				"status": "confirmed",
				"evidence_refs": ["finding:%d"]
			}
		],
		"edges": [
			{
				"from": "s1",
				"to": "s2",
				"label": "clean path",
				"kind": "branch",
				"status": "confirmed",
				"evidence_refs": [%q]
			}
		]
	}`, art.ID, fnResp.EvidenceRef, savedAnn.ID, art.ID, fnResp.FindingNodeID, factEvRef)
	flReq := httptest.NewRequest(http.MethodPut, "/api/tasks/"+live.ID+"/re/flow?strict=1", strings.NewReader(flowBody))
	flReq.SetPathValue("id", live.ID)
	flRec := httptest.NewRecorder()
	s.reSaveFlowGraph(flRec, flReq)
	if flRec.Code != http.StatusOK {
		t.Fatalf("PUT /re/flow?strict=1 status=%d body=%s", flRec.Code, flRec.Body.String())
	}
	var flResp struct {
		FlowGraph  re.FlowGraph             `json:"flow_graph"`
		Provenance re.FlowProvenanceSummary `json:"provenance"`
		Warnings   []string                 `json:"warnings"`
	}
	if err := json.Unmarshal(flRec.Body.Bytes(), &flResp); err != nil {
		t.Fatalf("decode flow resp: %v", err)
	}
	if flResp.FlowGraph.SummaryBar != "Entry -> Checker" {
		t.Fatalf("summary_bar lost: %q", flResp.FlowGraph.SummaryBar)
	}
	if len(flResp.FlowGraph.Stages) != 2 || len(flResp.FlowGraph.Stages[0].Details) != 2 || flResp.FlowGraph.Stages[0].VA != "0x140002fa0" {
		t.Fatalf("stage 0 normalization failed: %+v", flResp.FlowGraph.Stages[0])
	}
	if flResp.FlowGraph.Stages[1].Kind != "transform" || len(flResp.FlowGraph.Stages[1].Details) != 1 {
		t.Fatalf("stage 1 normalization failed: %+v", flResp.FlowGraph.Stages[1])
	}
	if flResp.FlowGraph.Edges[0].Kind != "branch_real" {
		t.Fatalf("edge 0 kind normalization failed: %+v", flResp.FlowGraph.Edges[0])
	}
	if flResp.Provenance.BackedConfirmedStages != 2 || flResp.Provenance.BackedConfirmedEdges != 1 {
		t.Fatalf("expected 2/2 stages and 1/1 edge backed (incl. finding node_id fallback), got %+v", flResp.Provenance)
	}
	if len(flResp.Warnings) < 4 {
		t.Fatalf("expected alias/kind normalization warnings, got %v", flResp.Warnings)
	}
}

// TestREDocsFlowExamples_OpenAPIClient_AndMCPTwoClientActivity_PG verifies all three
// Astra acceptance criteria for 2a52ed6+ over real PostgreSQL, real HTTP handlers, and
// a compiled cmd/reartex-mcp stdio binary:
//  1. P1 Flow examples: read verbatim JSON blocks from BOTH published MCP resources
//     (reartex://docs/api and reartex://skills/re-artex-api), replace only the task fact ID,
//     publish each via MCP reartex_set_flow (strict=true) with 0 warnings, and read back.
//  2. P1 OpenAPI client: drive handoff -> intent -> solve -> fact -> handoff using paths,
//     request schema properties, and response schema fields discovered from /api/openapi.json,
//     confirming backend_executed provenance.
//  3. P2 MCP activity reading: Client #1 runs solve + logs fact via MCP; Client #2 (fresh MCP
//     process) reads original activity via reartex_get_activity & reartex_list_activities,
//     matches direct HTTP GET byte-for-byte on JSON fields, and creates ZERO new activities.
func TestREDocsFlowExamples_OpenAPIClient_AndMCPTwoClientActivity_PG(t *testing.T) {
	skipWithoutDSN(t)
	if _, err := re.FindPythonInterpreter(); err != nil {
		t.Skipf("python interpreter unavailable: %v", err)
	}
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
		t.Fatalf("db.Open: %v", err)
	}
	defer pg.Close()

	td := t.TempDir()
	blobs := re.NewBlobStore(filepath.Join(td, "artifacts"))
	row, err := pg.CreateTaskWithOptions("Astra MCP & OpenAPI Acceptance", "Verify byte count of sample artifact", db.TaskCreateOptions{
		Name:   "Astra MCP E2E",
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id = $1`, row.ID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id = $1`, row.ExplorationID)
	})

	sampleBytes := []byte("ASTRA-24-BYTE-FIXTURE!!!")
	sum := sha256.Sum256(sampleBytes)
	if _, _, err := blobs.Put(bytes.NewReader(sampleBytes)); err != nil {
		t.Fatalf("blobs.Put: %v", err)
	}
	art, err := pg.UpsertREArtifact(&re.InspectionResult{
		Artifact: re.Artifact{
			Filename: "fixture.bin",
			SHA256:   hex.EncodeToString(sum[:]),
			Size:     int64(len(sampleBytes)),
			Format:   "raw-binary",
		},
	}, row.ID, "primary", "test", nil)
	if err != nil {
		t.Fatalf("upsert artifact: %v", err)
	}

	store := pg.Exploration(row.ExplorationID)
	live := &Task{
		ID:        strconv.FormatInt(row.ID, 10),
		ExpID:     row.ExplorationID,
		Name:      row.Name,
		Domain:    re.DomainRE,
		REProfile: (re.Profile{}).Normalized(),
		Goal:      row.Goal,
		Status:    "paused",
		Paused:    true,
		Store:     store,
	}
	s := &Server{
		skillDir: filepath.Join("..", "skills"),
		m: &Manager{
			pg:      pg,
			dir:     td,
			reBlobs: blobs,
			tasks:   map[string]*Task{live.ID: live},
		},
	}

	mux := http.NewServeMux()
	s.registerRERoutes(mux)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Build real cmd/reartex-mcp binary into temp dir
	mcpBin := filepath.Join(td, "reartex-mcp")
	if runtime.GOOS == "windows" {
		mcpBin += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", mcpBin, "../cmd/reartex-mcp")
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build cmd/reartex-mcp: %v\n%s", bErr, string(out))
	}

	runMCP := func(reqs ...map[string]any) []map[string]any {
		t.Helper()
		var buf strings.Builder
		for _, r := range reqs {
			b, _ := json.Marshal(r)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		cmd := exec.Command(mcpBin, "-url", ts.URL, "-token", "test-bearer-token")
		cmd.Stdin = strings.NewReader(buf.String())
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("reartex-mcp run failed: %v\nstderr=%s\nstdout=%s", err, stderr.String(), stdout.String())
		}
		lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
		out := make([]map[string]any, 0, len(lines))
		for _, ln := range lines {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(ln), &m); err != nil {
				t.Fatalf("decode MCP response line %q: %v", ln, err)
			}
			out = append(out, m)
		}
		return out
	}

	extractToolText := func(resp map[string]any) (string, bool) {
		t.Helper()
		if resp["error"] != nil {
			t.Fatalf("MCP RPC error: %+v", resp["error"])
		}
		res := resp["result"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		content := res["content"].([]any)
		first := content[0].(map[string]any)
		return first["text"].(string), isErr
	}

	// ---- PART A (P2 #3): MCP Client #1 writes intent -> solve -> fact -> closes intent ----
	c1 := runMCP(
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-03-26"}},
		map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name":      "reartex_create_intent",
			"arguments": map[string]any{"task_id": row.ID, "summary": "Count artifact bytes via MCP client 1", "state": "running"},
		}},
	)
	intTxt, isErr := extractToolText(c1[1])
	if isErr {
		t.Fatalf("client 1 create_intent failed: %s", intTxt)
	}
	var intCreated struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal([]byte(intTxt), &intCreated)
	if intCreated.ID <= 0 {
		t.Fatalf("expected positive intent id, got %s", intTxt)
	}

	c1Solve := runMCP(
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "reartex_run_solve",
			"arguments": map[string]any{
				"task_id":         row.ID,
				"intent_id":       intCreated.ID,
				"artifact_id":     art.ID,
				"timeout_seconds": 20,
				"script":          "import os\np=os.environ['ARTEX_ARTIFACT_PATH']\nprint('FIXTURE_LEN=' + str(os.path.getsize(p)))\n",
			},
		}},
	)
	solveTxt, isErr := extractToolText(c1Solve[0])
	if isErr {
		t.Fatalf("client 1 run_solve failed: %s", solveTxt)
	}
	var solveOut struct {
		ActivityID      int64  `json:"activity_id"`
		ExecutionOrigin string `json:"execution_origin"`
		Stdout          string `json:"stdout"`
	}
	_ = json.Unmarshal([]byte(solveTxt), &solveOut)
	if solveOut.ActivityID <= 0 || solveOut.ExecutionOrigin != re.ExecOriginBackend || !strings.Contains(solveOut.Stdout, "FIXTURE_LEN=24") {
		t.Fatalf("unexpected MCP solve output: %s", solveTxt)
	}

	c1Fact := runMCP(
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name": "reartex_record_fact",
			"arguments": map[string]any{
				"task_id":     row.ID,
				"intent_id":   intCreated.ID,
				"fact_type":   "observation",
				"source":      "tool_output",
				"confidence":  "observed",
				"activity_id": solveOut.ActivityID,
				"summary":     "Verified fixture.bin size is 24 bytes",
				"evidence":    "FIXTURE_LEN=24",
			},
		}},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name":      "reartex_update_intent",
			"arguments": map[string]any{"task_id": row.ID, "intent_id": intCreated.ID, "state": "done", "summary": "Counted 24 bytes"},
		}},
	)
	factTxt, isErr := extractToolText(c1Fact[0])
	if isErr {
		t.Fatalf("client 1 record_fact failed: %s", factTxt)
	}
	var factCreated struct {
		ID              int64  `json:"id"`
		EvidenceRef     string `json:"evidence_ref"`
		ExecutionOrigin string `json:"execution_origin"`
	}
	_ = json.Unmarshal([]byte(factTxt), &factCreated)
	if factCreated.ID <= 0 || factCreated.ExecutionOrigin != re.ExecOriginBackend {
		t.Fatalf("unexpected MCP fact output: %s", factTxt)
	}

	// Count exact activity rows BEFORE Client #2 performs read-only handoff + activity inspection
	var actCountBefore int
	if err := pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id = $1`, row.ExplorationID).Scan(&actCountBefore); err != nil {
		t.Fatalf("count activities before: %v", err)
	}

	// ---- PART B (P2 #3): Independent MCP Client #2 reads handoff, original activity & list ----
	c2Handoff := runMCP(
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name":      "reartex_handoff",
			"arguments": map[string]any{"task_id": row.ID, "format": "json"},
		}},
	)
	hoTxt, isErr := extractToolText(c2Handoff[0])
	if isErr {
		t.Fatalf("client 2 handoff failed: %s", hoTxt)
	}
	var ho handoffPayload
	if err := json.Unmarshal([]byte(hoTxt), &ho); err != nil {
		t.Fatalf("decode client 2 handoff: %v", err)
	}
	var foundProvActID int64
	for _, f := range ho.Facts {
		if f.ID == factCreated.ID && f.ExecutionOrigin == re.ExecOriginBackend {
			foundProvActID = f.ProvenanceActivityID
		}
	}
	if foundProvActID != solveOut.ActivityID {
		t.Fatalf("client 2 handoff did not expose provenance_activity_id=%d, got %d", solveOut.ActivityID, foundProvActID)
	}

	c2Reads := runMCP(
		map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
			"name":      "reartex_get_activity",
			"arguments": map[string]any{"task_id": row.ID, "activity_id": foundProvActID},
		}},
		map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
			"name":      "reartex_list_activities",
			"arguments": map[string]any{"task_id": row.ID, "limit": 50},
		}},
	)
	mcpActTxt, isErr := extractToolText(c2Reads[0])
	if isErr {
		t.Fatalf("client 2 reartex_get_activity failed: %s", mcpActTxt)
	}
	mcpListTxt, isErr := extractToolText(c2Reads[1])
	if isErr {
		t.Fatalf("client 2 reartex_list_activities failed: %s", mcpListTxt)
	}
	if !strings.Contains(mcpListTxt, fmt.Sprintf(`"id":%d`, foundProvActID)) {
		t.Fatalf("client 2 reartex_list_activities missing activity %d: %s", foundProvActID, mcpListTxt)
	}

	// Cross-check MCP Client #2's reartex_get_activity response against direct HTTP GET
	httpResp, err := http.Get(fmt.Sprintf("%s/api/tasks/%d/brain/activity/%d", ts.URL, row.ID, foundProvActID))
	if err != nil {
		t.Fatalf("direct HTTP GET activity: %v", err)
	}
	httpActBytes, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("direct HTTP GET activity status=%d body=%s", httpResp.StatusCode, string(httpActBytes))
	}
	var mcpActMap, httpActMap map[string]any
	if err := json.Unmarshal([]byte(mcpActTxt), &mcpActMap); err != nil {
		t.Fatalf("decode mcp activity json: %v", err)
	}
	if err := json.Unmarshal(httpActBytes, &httpActMap); err != nil {
		t.Fatalf("decode http activity json: %v", err)
	}
	if !reflect.DeepEqual(mcpActMap, httpActMap) {
		t.Fatalf("MCP reartex_get_activity differs from HTTP GET:\nMCP:  %s\nHTTP: %s", mcpActTxt, string(httpActBytes))
	}
	if !strings.Contains(fmt.Sprint(mcpActMap["detail"]), "FIXTURE_LEN=24") {
		t.Fatalf("reartex_get_activity missing original stdout detail: %s", mcpActTxt)
	}

	// Verify reading activities & handoff created ZERO new activities!
	var actCountAfter int
	if err := pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id = $1`, row.ExplorationID).Scan(&actCountAfter); err != nil {
		t.Fatalf("count activities after: %v", err)
	}
	if actCountAfter != actCountBefore {
		t.Fatalf("read-only MCP handoff/get_activity/list_activities unexpectedly created activities: before=%d after=%d", actCountBefore, actCountAfter)
	}

	// ---- PART C (P1 #1): Read verbatim Flow JSON from BOTH published MCP resources & submit strict ----
	for _, uri := range []string{"reartex://docs/api", "reartex://skills/re-artex-api"} {
		resps := runMCP(
			map[string]any{"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": map[string]any{"uri": uri}},
		)
		if resps[0]["error"] != nil {
			t.Fatalf("resources/read %s failed: %+v", uri, resps[0]["error"])
		}
		contents := resps[0]["result"].(map[string]any)["contents"].([]any)
		mdText := contents[0].(map[string]any)["text"].(string)
		rawFlow := extractFlowJSONBlockFromMarkdown(t, uri, mdText)
		// Replace ONLY the placeholder task fact ref ("fact:10") with this task's real fact ref
		patched := strings.ReplaceAll(string(rawFlow), `"fact:10"`, fmt.Sprintf("%q", factCreated.EvidenceRef))
		var flowObj map[string]any
		if err := json.Unmarshal([]byte(patched), &flowObj); err != nil {
			t.Fatalf("%s patched flow json invalid: %v", uri, err)
		}
		flowObj["task_id"] = row.ID
		flowObj["strict"] = true

		flowResps := runMCP(
			map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
				"name":      "reartex_set_flow",
				"arguments": flowObj,
			}},
			map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{
				"name":      "reartex_get_flow",
				"arguments": map[string]any{"task_id": row.ID},
			}},
		)
		setTxt, setErr := extractToolText(flowResps[0])
		if setErr {
			t.Fatalf("%s verbatim flow example failed MCP strict reartex_set_flow: %s", uri, setTxt)
		}
		var setParsed struct {
			Provenance re.FlowProvenanceSummary `json:"provenance"`
			Warnings   []string                 `json:"warnings"`
		}
		_ = json.Unmarshal([]byte(setTxt), &setParsed)
		if len(setParsed.Warnings) != 0 {
			t.Fatalf("%s verbatim flow example produced warnings: %v", uri, setParsed.Warnings)
		}
		if setParsed.Provenance.BackedConfirmedStages != 2 || setParsed.Provenance.BackedConfirmedEdges != 1 {
			t.Fatalf("%s expected 2/2 stages and 1/1 edge backed, got %+v", uri, setParsed.Provenance)
		}

		getTxt, getErr := extractToolText(flowResps[1])
		if getErr {
			t.Fatalf("%s reartex_get_flow failed: %s", uri, getTxt)
		}
		var getParsed struct {
			FlowGraph re.FlowGraph `json:"flow_graph"`
		}
		_ = json.Unmarshal([]byte(getTxt), &getParsed)
		if len(getParsed.FlowGraph.Stages) != 2 || len(getParsed.FlowGraph.Edges) != 1 {
			t.Fatalf("%s read-back flow mismatch: stages=%d edges=%d", uri, len(getParsed.FlowGraph.Stages), len(getParsed.FlowGraph.Edges))
		}
	}

	// ---- PART D (P1 #2): Spec-driven HTTP client from /api/openapi.json (handoff -> intent -> solve -> fact -> handoff) ----
	oaResp, err := http.Get(ts.URL + "/api/openapi.json")
	if err != nil {
		t.Fatalf("GET /api/openapi.json: %v", err)
	}
	oaBytes, _ := io.ReadAll(oaResp.Body)
	_ = oaResp.Body.Close()
	var oaSpec struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(oaBytes, &oaSpec); err != nil {
		t.Fatalf("decode openapi spec: %v", err)
	}

	requireSpecProp := func(path, method, section, code, prop string) {
		t.Helper()
		op := oaSpec.Paths[path][method]
		if op == nil {
			t.Fatalf("OpenAPI missing %s %s", method, path)
		}
		var schema map[string]any
		if section == "request" {
			rb := op["requestBody"].(map[string]any)
			schema = rb["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		} else {
			rObj := op["responses"].(map[string]any)[code].(map[string]any)
			schema = rObj["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		}
		props := schema["properties"].(map[string]any)
		if _, ok := props[prop]; !ok {
			t.Fatalf("OpenAPI %s %s %s schema missing property %q", method, path, section, prop)
		}
	}

	// Verify spec declares every field needed by a generated client across the 4-step chain
	requireSpecProp("/api/tasks/{id}/brain/handoff", "get", "response", "200", "facts")
	requireSpecProp("/api/tasks/{id}/brain/intents", "post", "request", "", "summary")
	requireSpecProp("/api/tasks/{id}/brain/intents", "post", "response", "201", "id")
	requireSpecProp("/api/tasks/{id}/re/solve", "post", "request", "", "script")
	requireSpecProp("/api/tasks/{id}/re/solve", "post", "request", "", "intent_id")
	requireSpecProp("/api/tasks/{id}/re/solve", "post", "response", "200", "activity_id")
	requireSpecProp("/api/tasks/{id}/re/solve", "post", "response", "200", "execution_origin")
	requireSpecProp("/api/tasks/{id}/brain/facts", "post", "request", "", "activity_id")
	requireSpecProp("/api/tasks/{id}/brain/facts", "post", "request", "", "summary")
	requireSpecProp("/api/tasks/{id}/brain/facts", "post", "response", "201", "id")
	requireSpecProp("/api/tasks/{id}/brain/facts", "post", "response", "201", "execution_origin")

	doJSON := func(method, tplPath string, body map[string]any) (int, map[string]any) {
		t.Helper()
		urlStr := ts.URL + strings.ReplaceAll(tplPath, "{id}", live.ID)
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, urlStr, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, urlStr, err)
		}
		defer resp.Body.Close()
		rawBody, _ := io.ReadAll(resp.Body)
		var parsed map[string]any
		_ = json.Unmarshal(rawBody, &parsed)
		return resp.StatusCode, parsed
	}

	// Execute spec-driven chain: handoff -> intent -> solve -> fact -> handoff
	st, _ := doJSON(http.MethodGet, "/api/tasks/{id}/brain/handoff", nil)
	if st != http.StatusOK {
		t.Fatalf("spec client GET handoff status=%d", st)
	}
	st, specIntent := doJSON(http.MethodPost, "/api/tasks/{id}/brain/intents", map[string]any{"summary": "OpenAPI client chain"})
	if st != http.StatusCreated {
		t.Fatalf("spec client POST intent status=%d body=%+v", st, specIntent)
	}
	specIntentID := int64(specIntent["id"].(float64))

	st, specSolve := doJSON(http.MethodPost, "/api/tasks/{id}/re/solve", map[string]any{
		"intent_id": specIntentID,
		"script":    "print('SPEC_CHAIN_OK')\n",
	})
	if st != http.StatusOK {
		t.Fatalf("spec client POST solve status=%d body=%+v", st, specSolve)
	}
	specActID := int64(specSolve["activity_id"].(float64))
	if specActID <= 0 || specSolve["execution_origin"] != re.ExecOriginBackend {
		t.Fatalf("spec client solve missing activity_id/backend_executed: %+v", specSolve)
	}

	st, specFact := doJSON(http.MethodPost, "/api/tasks/{id}/brain/facts", map[string]any{
		"intent_id":   specIntentID,
		"fact_type":   "observation",
		"source":      "tool_output",
		"confidence":  "observed",
		"activity_id": specActID,
		"summary":     "OpenAPI spec-driven client fact",
		"evidence":    "SPEC_CHAIN_OK",
	})
	if st != http.StatusCreated || specFact["execution_origin"] != re.ExecOriginBackend {
		t.Fatalf("spec client POST fact failed: status=%d body=%+v", st, specFact)
	}
	specFactID := int64(specFact["id"].(float64))

	st, specHandoff := doJSON(http.MethodGet, "/api/tasks/{id}/brain/handoff", nil)
	if st != http.StatusOK {
		t.Fatalf("spec client final GET handoff status=%d", st)
	}
	foundSpecFact := false
	for _, rawF := range specHandoff["facts"].([]any) {
		fm := rawF.(map[string]any)
		if int64(fm["id"].(float64)) == specFactID && fm["execution_origin"] == re.ExecOriginBackend && int64(fm["provenance_activity_id"].(float64)) == specActID {
			foundSpecFact = true
			break
		}
	}
	if !foundSpecFact {
		t.Fatalf("spec client final handoff missing backend_executed fact #%d (act #%d)", specFactID, specActID)
	}
}
