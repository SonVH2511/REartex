package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

// TestRound1_PlannerPreviewAndGetWorkerOutput_Unified verifies Vòng 1 Item 1:
//   - Case A: worker disproves its earlier hypothesis and times out (state=exhausted,
//     no 'result' activity). Both planner preview and get_worker_output MUST pick
//     the LAST 'text' activity (same activity_id) and carry state=exhausted.
//   - Case B: worker emits > 1,000 activities before its final 'result' at step 1015.
//     Both planner preview and get_worker_output MUST read past the 1,000th row,
//     pick the exact same activity_id (#1015), and carry state=done.
func TestRound1_PlannerPreviewAndGetWorkerOutput_Unified(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("Round1 worker output sync", "Verify preview/tool agreement", db.TaskCreateOptions{
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	exp := d.Exploration(task.ExplorationID)
	plannerTS := NewToolSet(exp, "planner")
	plannerTS.SetTaskID(task.ID)

	// --- Case A: Worker disproves its turn-1 guess, then times out without 'result' ---
	intentTimeout := addGuardNode(t, exp, db.KindIntent, map[string]any{"summary": "Probe sub_401000"}, "exhausted")
	firstTextID, err := exp.AppendActivity(db.Activity{
		NodeID: &intentTimeout, Worker: "worker-1", Kind: "text",
		Summary: "Initial guess: sub_401000 is the checker",
		Detail:  "Initial guess: sub_401000 is the checker accepting FLAG{decoy}",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exp.AppendActivity(db.Activity{
		NodeID: &intentTimeout, Worker: "worker-1", Kind: "tool_result", Tool: "re_python_solve",
		Summary: "decoy rejected by final_checker", Detail: "final_checker(FLAG{decoy}) -> 0",
	}); err != nil {
		t.Fatal(err)
	}
	lastTextID, err := exp.AppendActivity(db.Activity{
		NodeID: &intentTimeout, Worker: "worker-1", Kind: "text",
		Summary: "Hypothesis disproved: sub_401000 is a decoy",
		Detail:  "Hypothesis disproved: sub_401000 is a decoy; final_checker at 0x401100 rejected FLAG{decoy} before timeout.",
	})
	if err != nil {
		t.Fatal(err)
	}

	previewA := workerOutput(exp, intentTimeout)
	toolResA := callGuardTool(t, plannerTS.getWorkerOutput(), fmt.Sprintf(`{"intent_id":%d}`, intentTimeout))
	if toolResA.IsError {
		t.Fatalf("get_worker_output (timeout) error: %s", toolResA.Flatten())
	}
	var toolA map[string]any
	if err := json.Unmarshal([]byte(toolResA.Flatten()), &toolA); err != nil {
		t.Fatalf("parse get_worker_output JSON: %v (%q)", err, toolResA.Flatten())
	}

	if int64(toolA["activity_id"].(float64)) != lastTextID {
		t.Fatalf("timeout case: tool picked activity_id=%v (first was %d), want last text %d", toolA["activity_id"], firstTextID, lastTextID)
	}
	if toolA["intent_state"] != "exhausted" || toolA["activity_kind"] != "text" {
		t.Fatalf("timeout case: unexpected state/kind in tool: %+v", toolA)
	}
	if !strings.Contains(previewA, fmt.Sprintf("activity=#%d", lastTextID)) ||
		!strings.Contains(previewA, "state=exhausted") ||
		!strings.Contains(previewA, "Hypothesis disproved") ||
		strings.Contains(previewA, "Initial guess") {
		t.Fatalf("timeout case: preview did not match latest disproved text/state: %q", previewA)
	}
	t.Logf("CASE_A_PREVIEW: %s", previewA)
	t.Logf("CASE_A_TOOL:    %s", toolResA.Flatten())

	// --- Case B: > 1,000 activities before final 'result' ---
	intentLong := addGuardNode(t, exp, db.KindIntent, map[string]any{"summary": "Deep trace past 1000 steps"}, "done")
	if _, err := exp.AppendActivity(db.Activity{
		NodeID: &intentLong, Worker: "worker-2", Kind: "text",
		Summary: "Early step-1 note", Detail: "Early step-1 note before bulk trace",
	}); err != nil {
		t.Fatal(err)
	}
	// Bulk-insert 1,005 intermediate tool_result rows directly to stay fast (~5ms)
	if _, err := d.Exec(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, summary, detail)
SELECT $1, $2, 'worker-2', 'tool_result', 're_read_bytes', 'step ' || g, 'bulk step ' || g
FROM generate_series(1, 1005) AS g`, task.ExplorationID, intentLong); err != nil {
		t.Fatalf("bulk insert activities: %v", err)
	}
	finalResultID, err := exp.AppendActivity(db.Activity{
		NodeID: &intentLong, Worker: "worker-2", Kind: "result",
		Summary: "Post-1000 final verified answer",
		Detail:  "Post-1000 final verified answer: recovered REAL_KEY42 after 1006 activities.",
	})
	if err != nil {
		t.Fatal(err)
	}

	previewB := workerOutput(exp, intentLong)
	toolResB := callGuardTool(t, plannerTS.getWorkerOutput(), fmt.Sprintf(`{"intent_id":%d}`, intentLong))
	if toolResB.IsError {
		t.Fatalf("get_worker_output (long) error: %s", toolResB.Flatten())
	}
	var toolB map[string]any
	if err := json.Unmarshal([]byte(toolResB.Flatten()), &toolB); err != nil {
		t.Fatalf("parse get_worker_output JSON: %v", err)
	}

	if int64(toolB["activity_id"].(float64)) != finalResultID {
		t.Fatalf("post-1000 case: tool picked activity_id=%v, want %d", toolB["activity_id"], finalResultID)
	}
	if toolB["intent_state"] != "done" || toolB["activity_kind"] != "result" {
		t.Fatalf("post-1000 case: unexpected state/kind: %+v", toolB)
	}
	if !strings.Contains(previewB, fmt.Sprintf("activity=#%d", finalResultID)) ||
		!strings.Contains(previewB, "state=done") ||
		!strings.Contains(previewB, "Post-1000 final verified answer") {
		t.Fatalf("post-1000 case: preview missed final result after 1000 steps: %q", previewB)
	}
	t.Logf("CASE_B_PREVIEW: %s", previewB)
	t.Logf("CASE_B_TOOL:    %s", toolResB.Flatten())
}

// TestRound1_ProveGoal_RECriteriaAndAtomicRollbackRetry verifies Vòng 1 Item 2:
//   - Static resource string or sub-routine-only ("Routine-verified") fact CANNOT close a checker goal.
//   - Full checker acceptance + targeted negative control closes the checker goal.
//   - Capture goal without executable checker closes cleanly with reproducible transform + offset evidence.
//   - Simulated edge-write failure rolls back atomically (goal remains open, 0 proves edges);
//     retrying after clearing the error succeeds and creates exactly 1 proves edge.
func TestRound1_ProveGoal_RECriteriaAndAtomicRollbackRetry(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	// 1. Checker goal test
	taskChk, err := d.CreateTaskWithOptions("Round1 checker gate", "Find accepted flag for NeonOutRun checker", db.TaskCreateOptions{
		Domain:    re.DomainRE,
		REProfile: re.Profile{Objective: re.ObjectiveCTF},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskChk.ID) })

	exp := d.Exploration(taskChk.ExplorationID)
	goalChk := addGuardNode(t, exp, db.KindGoal, map[string]any{"text": "Recover accepted flag that passes the final checker"}, "open")
	intentID := addGuardNode(t, exp, db.KindIntent, map[string]any{"summary": "Verify candidate flag"}, "running")

	workerTS := NewToolSet(exp, "worker-re")
	workerTS.SetTaskID(taskChk.ID)
	workerTS.SetOwnerNode(intentID)
	workerTS.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveCTF}, d, nil)

	plannerTS := NewToolSet(exp, "planner")
	plannerTS.SetTaskID(taskChk.ID)
	plannerTS.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveCTF}, d, nil)

	// 1A. Fact backed ONLY by static string search in .rodata -> MUST be refused!
	roStrLine := `va=0x402060 string="FLAG{static_rodata_trap_99}"`
	if _, err := exp.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "worker-re", Kind: "tool_result", Tool: "re_search_strings",
		Summary: "found FLAG string", Detail: roStrLine,
	}); err != nil {
		t.Fatal(err)
	}
	factStatic := parseRecordedFactID(t, callGuardTool(t, workerTS.recordFact(), fmt.Sprintf(
		`{"summary":"Found FLAG{static_rodata_trap_99} in .rodata","confidence":"observed","source":"tool_output","evidence":%q}`, roStrLine,
	)).Flatten())
	if res := callGuardTool(t, plannerTS.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"flag found"}`, goalChk, factStatic)); !res.IsError || nodeState(t, exp, goalChk) != "open" {
		t.Fatalf("static .rodata string fact must NOT close checker goal: IsError=%v state=%s out=%q", res.IsError, nodeState(t, exp, goalChk), res.Flatten())
	}

	// 1B. Fact backed ONLY by a sub-routine check ("Routine-verified") -> MUST be refused!
	subLine := "unicorn_subroutine decoy_check(FLAG{decoy_fake_01}) -> 1"
	if _, err := exp.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "worker-re", Kind: "tool_result", Tool: "re_python_solve",
		Summary: "sub-routine returned 1", Detail: subLine,
	}); err != nil {
		t.Fatal(err)
	}
	factRoutine := parseRecordedFactID(t, callGuardTool(t, workerTS.recordFact(), fmt.Sprintf(
		`{"summary":"Routine-verified: sub-routine decoy_check accepted FLAG{decoy_fake_01}","confidence":"observed","source":"tool_output","evidence":%q}`, subLine,
	)).Flatten())
	if res := callGuardTool(t, plannerTS.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"routine-verified candidate"}`, goalChk, factRoutine)); !res.IsError || nodeState(t, exp, goalChk) != "open" {
		t.Fatalf("routine-verified sub-routine fact must NOT close checker goal: IsError=%v state=%s out=%q", res.IsError, nodeState(t, exp, goalChk), res.Flatten())
	}

	// 1C. Fact verified on unmodified final checker + targeted 1-byte negative control -> ACCEPTED,
	//     but first simulate an edge-write failure to verify atomic rollback + clean retry!
	finalLine := "final_checker(REAL_KEY42) accept=1; negative_control(REAL_KEY43) neg_ctrl=0"
	if _, err := exp.AppendActivity(db.Activity{
		NodeID: &intentID, Worker: "worker-re", Kind: "tool_result", Tool: "re_python_solve",
		Summary: "final checker verified", Detail: finalLine,
	}); err != nil {
		t.Fatal(err)
	}
	factFinal := parseRecordedFactID(t, callGuardTool(t, workerTS.recordFact(), fmt.Sprintf(
		`{"summary":"Checker-verified: unmodified final checker accepted REAL_KEY42 and rejected 1-byte negative control REAL_KEY43","confidence":"observed","source":"tool_output","evidence":%q}`, finalLine,
	)).Flatten())

	// Simulate edge-write failure inside ProveGoalAtomic transaction
	exp.SetProveGoalEdgeHookForTest(func(_, _ int64) error {
		return errors.New("simulated edge write failure")
	})
	resFail := callGuardTool(t, plannerTS.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"full checker + negative control verified"}`, goalChk, factFinal))
	if !resFail.IsError || nodeState(t, exp, goalChk) != "open" || plannerTS.GoalMet {
		t.Fatalf("simulated edge failure must roll back goal state to open: IsError=%v state=%s GoalMet=%v out=%q", resFail.IsError, nodeState(t, exp, goalChk), plannerTS.GoalMet, resFail.Flatten())
	}
	var edgeCnt int
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND rel=$2 AND dst_id=$3`, taskChk.ExplorationID, db.RelProves, goalChk).Scan(&edgeCnt); err != nil {
		t.Fatal(err)
	}
	if edgeCnt != 0 {
		t.Fatalf("rolled-back prove_goal must leave 0 proves edges, found %d", edgeCnt)
	}

	// Clear injected error and retry -> succeeds with exactly 1 valid proves edge!
	exp.SetProveGoalEdgeHookForTest(nil)
	resOK := callGuardTool(t, plannerTS.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"full checker + negative control verified"}`, goalChk, factFinal))
	if resOK.IsError || nodeState(t, exp, goalChk) != "met" || !plannerTS.GoalMet {
		t.Fatalf("retry prove_goal must succeed: IsError=%v state=%s GoalMet=%v out=%q", resOK.IsError, nodeState(t, exp, goalChk), plannerTS.GoalMet, resOK.Flatten())
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`, taskChk.ExplorationID, factFinal, db.RelProves, goalChk).Scan(&edgeCnt); err != nil {
		t.Fatal(err)
	}
	if edgeCnt != 1 {
		t.Fatalf("retried prove_goal must create exactly 1 proves edge, found %d", edgeCnt)
	}

	// 2. Capture-only goal (no executable checker)
	taskCap, err := d.CreateTaskWithOptions("Round1 capture gate", "Recover plaintext from packet capture", db.TaskCreateOptions{
		Domain:    re.DomainRE,
		REProfile: re.Profile{Objective: re.ObjectiveProtocolFormat},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskCap.ID) })
	expCap := d.Exploration(taskCap.ExplorationID)
	goalCap := addGuardNode(t, expCap, db.KindGoal, map[string]any{"text": "Recover plaintext payload from capture stream without checker"}, "open")
	intentCap := addGuardNode(t, expCap, db.KindIntent, map[string]any{"summary": "Decode capture stream"}, "running")
	wCap := NewToolSet(expCap, "worker-re")
	wCap.SetTaskID(taskCap.ID)
	wCap.SetOwnerNode(intentCap)
	wCap.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveProtocolFormat}, d, nil)
	pCap := NewToolSet(expCap, "planner")
	pCap.SetTaskID(taskCap.ID)
	pCap.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveProtocolFormat}, d, nil)

	// 2A. Bare flag-like string without stream/offset/transform -> refused!
	bareCapLine := "saw ASCII text FLAG{maybe_this}"
	if _, err := expCap.AppendActivity(db.Activity{NodeID: &intentCap, Kind: "tool_result", Tool: "re_search_strings", Detail: bareCapLine}); err != nil {
		t.Fatal(err)
	}
	factBareCap := parseRecordedFactID(t, callGuardTool(t, wCap.recordFact(), fmt.Sprintf(
		`{"summary":"Saw FLAG{maybe_this}","confidence":"observed","source":"tool_output","evidence":%q}`, bareCapLine,
	)).Flatten())
	if res := callGuardTool(t, pCap.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"looks like flag"}`, goalCap, factBareCap)); !res.IsError || nodeState(t, expCap, goalCap) != "open" {
		t.Fatalf("bare flag-like string without offset/transform must be refused on capture goal: IsError=%v out=%q", res.IsError, res.Flatten())
	}

	// 2B. Reproducible capture transform with stream/offset + CRC32 -> accepted!
	goodCapLine := "stream=tcp:2 offset=0x400 xor_decode key=0x5a crc32=0x9f12a344 valid=true plaintext=CAPTURE_OK"
	if _, err := expCap.AppendActivity(db.Activity{NodeID: &intentCap, Kind: "tool_result", Tool: "re_python_solve", Detail: goodCapLine}); err != nil {
		t.Fatal(err)
	}
	factGoodCap := parseRecordedFactID(t, callGuardTool(t, wCap.recordFact(), fmt.Sprintf(
		`{"summary":"Recovered CAPTURE_OK from stream tcp:2 offset 0x400 via reproducible XOR 0x5a transform with valid CRC32","confidence":"observed","source":"tool_output","evidence":%q}`, goodCapLine,
	)).Flatten())
	if res := callGuardTool(t, pCap.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"capture plaintext verified with CRC32"}`, goalCap, factGoodCap)); res.IsError || !pCap.GoalMet {
		t.Fatalf("valid capture recovery fact must close capture goal: IsError=%v GoalMet=%v out=%q", res.IsError, pCap.GoalMet, res.Flatten())
	}
}

// TestRound1_ActivityRefArtifactScopeAndCrossStageLineage verifies Vòng 1 Item 3:
//   - Same task with multiple artifacts: Stage A (primary), Stage B (unrelated), Stage C (extracted child of A).
//   - Unlinked activity fails for status="verified" but succeeds for status="hypothesis".
//   - Activity from Stage A is REJECTED for status="verified" on unrelated Stage B.
//   - Activity from Stage B is ACCEPTED for status="verified" on Stage B (single-stage).
//   - Activity from Stage A is ACCEPTED for status="verified" on Stage C when A -> C lineage / stage_links exists.
func TestRound1_ActivityRefArtifactScopeAndCrossStageLineage(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("Round1 activity artifact scope", "Verify multi-artifact activity ref scoping", db.TaskCreateOptions{
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	blobs := re.NewBlobStore(t.TempDir())
	ingest := func(raw []byte, name, role string, parentID int64) *re.Artifact {
		t.Helper()
		if _, _, err := blobs.Put(bytes.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
		insp, err := re.InspectBytes(raw, name)
		if err != nil {
			t.Fatal(err)
		}
		art, err := d.UpsertREArtifact(insp, task.ID, role, "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if parentID > 0 {
			if err := d.SetTaskArtifactParent(task.ID, art.ID, parentID); err != nil {
				t.Fatal(err)
			}
		}
		return art
	}

	artA := ingest(re.BuildBenignPE64Fixture(), "stage_a.dll", "primary", 0)
	artB := ingest(re.BuildBenignELF64RustFixture(), "stage_b_unrelated.elf", "primary", 0)
	artC := ingest(re.BuildFixtureSkippableCFFELF64().ELFBytes, "stage_c_unpacked.elf", "extracted", artA.ID)

	exp := d.Exploration(task.ExplorationID)
	intentID := addGuardNode(t, exp, db.KindIntent, map[string]any{"summary": "Analyze stages"}, "running")
	workerTS := NewToolSet(exp, "worker-re")
	workerTS.SetTaskID(task.ID)
	workerTS.SetOwnerNode(intentID)
	workerTS.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveCTF}, d, blobs)

	actUnlinked, err := exp.AppendActivity(db.Activity{
		NodeID: &intentID, Kind: "tool_result", Tool: "re_diagnose_providers",
		Summary: "providers listed", Detail: "go-native available",
	})
	if err != nil {
		t.Fatal(err)
	}
	actOnA, err := exp.AppendActivity(db.Activity{
		NodeID: &intentID, Kind: "tool_result", Tool: "re_get_symbol",
		Summary: "read loader in stage A", Detail: "stage A unpacks child blob",
		Metadata: buildREActivityMeta("re_get_symbol", artA.ID, "", "read loader in stage A"),
	})
	if err != nil {
		t.Fatal(err)
	}
	actOnB, err := exp.AppendActivity(db.Activity{
		NodeID: &intentID, Kind: "tool_result", Tool: "re_get_symbol",
		Summary: "read checker in stage B", Detail: "stage B compares 8 bytes",
		Metadata: buildREActivityMeta("re_get_symbol", artB.ID, "", "read checker in stage B"),
	})
	if err != nil {
		t.Fatal(err)
	}
	actExtractAC, err := exp.AppendActivity(db.Activity{
		NodeID: &intentID, Kind: "tool_result", Tool: "re_python_solve",
		Summary: "extracted stage C from stage A",
		Detail:  fmt.Sprintf(`{"extracted_artifacts":[{"artifact_id":%d}]}`, artC.ID),
		Metadata: buildREActivityMeta(
			"re_python_solve",
			artA.ID,
			fmt.Sprintf(`{"extracted_artifacts":[{"artifact_id":%d}]}`, artC.ID),
			"extracted stage C from stage A",
		),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unlinked activity -> rejected for verified, accepted for hypothesis!
	if res := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x401000","comment":"Claim from unlinked activity","status":"verified","evidence_ref":"activity:%d"}`, artB.ID, actUnlinked,
	)); !res.IsError {
		t.Fatalf("unlinked activity must fail verified annotation, got: %s", res.Flatten())
	}
	if res := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x401000","comment":"Working hypothesis noting unlinked activity","status":"hypothesis","evidence_ref":"activity:%d"}`, artB.ID, actUnlinked,
	)); res.IsError {
		t.Fatalf("unlinked activity must still be allowed for hypothesis, got error: %s", res.Flatten())
	}

	// 2. Stage A activity cited for unrelated Stage B -> REJECTED!
	if res := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x401000","comment":"Cross-citing unrelated stage A","status":"verified","evidence_ref":"activity:%d"}`, artB.ID, actOnA,
	)); !res.IsError || !strings.Contains(res.Flatten(), "no verified lineage") {
		t.Fatalf("activity on stage A must be rejected for unrelated stage B: IsError=%v out=%q", res.IsError, res.Flatten())
	}

	// 3. Stage B activity cited for Stage B (single-stage verified) -> ACCEPTED!
	if res := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x401000","renamed_to":"stage_b_check","comment":"Verified directly on stage B","status":"verified","evidence_ref":"activity:%d"}`, artB.ID, actOnB,
	)); res.IsError {
		t.Fatalf("single-stage activity on stage B must succeed, got: %s", res.Flatten())
	}

	// 4. Cross-stage A -> C (both via recorded parent_artifact_id lineage AND via extraction stage_links) -> ACCEPTED!
	if res := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x401000","renamed_to":"stage_c_from_a","comment":"Verified via stage A -> C lineage","status":"verified","evidence_ref":"activity:%d"}`, artC.ID, actOnA,
	)); res.IsError {
		t.Fatalf("cross-stage activity with recorded A -> C lineage must succeed, got: %s", res.Flatten())
	}
	if res := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x401100","renamed_to":"stage_c_extracted","comment":"Verified via extraction activity A -> C","status":"verified","evidence_ref":"activity:%d"}`, artC.ID, actExtractAC,
	)); res.IsError {
		t.Fatalf("extraction activity carrying stage_links A -> C must succeed, got: %s", res.Flatten())
	}
}

// TestRound1_PythonSolverViaWorkerEntryPoint verifies the Python solver boundary
// directly through the worker's re_python_solve tool entry point. It records
// OS, mode, actual backend, dummy-file read/write/canary behavior,
// and fail-closed behavior under ARTEX_RE_SOLVER_ISOLATION=strict).
func TestRound1_PythonSolverViaWorkerEntryPoint(t *testing.T) {
	if _, err := re.FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("Round1 solver entrypoint", "Verify solver boundary via worker tool", db.TaskCreateOptions{
		Domain:    re.DomainRE,
		REProfile: re.Profile{Objective: re.ObjectiveCTF, NetworkPolicy: "offline"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	blobs := re.NewBlobStore(t.TempDir())
	raw := re.BuildBenignPE64Fixture()
	if _, _, err := blobs.Put(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	insp, err := re.InspectBytes(raw, "dummy_input.dll")
	if err != nil {
		t.Fatal(err)
	}
	art, err := d.UpsertREArtifact(insp, task.ID, "primary", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	exp := d.Exploration(task.ExplorationID)
	workerTS := NewToolSet(exp, "worker-re")
	workerTS.SetTaskID(task.ID)
	workerTS.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveCTF, NetworkPolicy: "offline"}, d, blobs)

	canaryPath := filepath.Join(t.TempDir(), "outside_dummy.txt")
	if err := os.WriteFile(canaryPath, []byte("DUMMY_CANARY_VALUE"), 0o600); err != nil {
		t.Fatal(err)
	}

	script := fmt.Sprintf(`
import os, pathlib
inp = pathlib.Path(os.environ["ARTEX_ARTIFACT_PATH"]).read_bytes()
out = pathlib.Path(os.environ["ARTEX_EXTRACT_DIR"]) / "child_dummy.bin"
out.write_bytes(inp[:16])
try:
    c = pathlib.Path(r%q).read_text()
    canary_state = "READABLE:" + c
except Exception as e:
    canary_state = "BLOCKED:" + type(e).__name__
print("INPUT_BYTES:", len(inp), "CANARY:", canary_state)
`, canaryPath)

	argsJSON, _ := json.Marshal(map[string]any{
		"artifact_id": art.ID,
		"script":      script,
	})
	res := callGuardTool(t, workerTS.rePythonSolve(), string(argsJSON))
	if res.IsError {
		t.Fatalf("worker re_python_solve failed: %s", res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("parse re_python_solve output: %v (%q)", err, res.Flatten())
	}
	iso, _ := out["isolation"].(map[string]any)
	if iso == nil || iso["backend"] == "" || iso["os"] == "" {
		t.Fatalf("worker re_python_solve missing isolation metadata: %+v", out)
	}
	t.Logf("WORKER_SOLVER_ENTRY: os=%v mode=%v backend=%v fs_enforced=%v net_enforced=%v stdout=%q extracted=%v",
		iso["os"], iso["mode"], iso["backend"], iso["filesystem_enforced"], iso["network_enforced"], out["stdout"], out["extracted_artifacts"])

	// Verify strict mode through the exact same worker tool entry point when bwrap is unavailable
	if iso["backend"] != "bwrap" {
		t.Setenv("ARTEX_RE_SOLVER_ISOLATION", "strict")
		resStrict := callGuardTool(t, workerTS.rePythonSolve(), string(argsJSON))
		if !resStrict.IsError || !strings.Contains(resStrict.Flatten(), "fail-closed") {
			t.Fatalf("strict mode via worker tool must fail closed without bwrap: IsError=%v out=%q", resStrict.IsError, resStrict.Flatten())
		}
		t.Logf("WORKER_SOLVER_STRICT_REFUSAL: %s", resStrict.Flatten())
	}
}
