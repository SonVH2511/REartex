package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func TestREDomainToolIsolationAndPrompts(t *testing.T) {
	ts := NewToolSet(nil, "worker-re")
	ts.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveFirmware}, nil, nil)
	if !ts.IsREDomain() {
		t.Fatal("expected IsREDomain() == true")
	}

	reTools := ts.REWorkerTools()
	names := map[string]bool{}
	for _, tool := range reTools {
		names[tool.Name()] = true
	}
	for _, want := range []string{
		"re_list_artifacts", "re_inspect_artifact", "re_translate_address",
		"re_search_strings", "re_read_bytes", "re_list_symbols", "re_get_symbol",
		"re_list_xrefs", "re_annotate", "re_run_static_provider", "re_python_solve", "re_bind_finding_artifact", "record_fact", "report_finding",
	} {
		if !names[want] {
			t.Errorf("REWorkerTools missing %q", want)
		}
	}
	// Ensure Pentest-only offensive/network tools are NOT in REWorkerTools
	for _, forbidden := range []string{"ingest_bbot", "ingest_scan_output", "insert_assets", "save_task_credential"} {
		if names[forbidden] {
			t.Errorf("REWorkerTools must not expose Pentest tool %q", forbidden)
		}
	}

	// Verify RE planner system prompt carries untrusted-data rules and profile boundaries without offensive instructions
	sys := rePlannerSystem("Document firmware partition layout", "/tmp/work", re.Profile{Objective: re.ObjectiveFirmware})
	for _, marker := range []string{"Objective: firmware", "Untrusted data rule", "never instruct workers to execute target binaries"} {
		if !strings.Contains(sys, marker) {
			t.Errorf("rePlannerSystem missing %q", marker)
		}
	}
}

func TestFormatLibraryAttributionNotice_CalibratedDerivedVsObserved(t *testing.T) {
	// 1. Cluster-derived attribution must explain proximity heuristic and allow targeted slicing
	derivedMsg := formatLibraryAttributionNotice("wry", "linker_cluster", re.ConfidenceDerived)
	if strings.Contains(derivedMsg, "STOP") || strings.Contains(derivedMsg, "Do NOT waste turns") {
		t.Fatalf("derived notice must not issue an absolute stop command: %q", derivedMsg)
	}
	for _, want := range []string{"reason=linker_cluster", "confidence=derived", "proximity", "compared buffer", "specific slice"} {
		if !strings.Contains(derivedMsg, want) {
			t.Errorf("derived notice missing %q: %q", want, derivedMsg)
		}
	}

	// 2. Observed direct-anchor attribution still deprioritizes boilerplate (control case) while permitting targeted data-flow override
	obsMsg := formatLibraryAttributionNotice("webkit2gtk", "source_path_ref", re.ConfidenceObserved)
	if strings.Contains(obsMsg, "STOP") || strings.Contains(obsMsg, "Do NOT waste turns") {
		t.Fatalf("observed notice must not issue an absolute stop command: %q", obsMsg)
	}
	for _, want := range []string{"reason=source_path_ref", "confidence=observed", "low priority", "relevant slice"} {
		if !strings.Contains(obsMsg, want) {
			t.Errorf("observed notice missing %q: %q", want, obsMsg)
		}
	}
}

func TestREPrompts_NoBrittleAbsolutesAndGoalMatchedCriteria(t *testing.T) {
	allPrompts := map[string]string{
		"goals":   reGoalsDefaultTmpl,
		"planner": rePlannerDefaultTmpl,
		"worker":  reWorkerDefaultTmpl,
		"solo":    reSoloDefaultTmpl,
	}
	for name, tmpl := range allPrompts {
		for _, banned := range []string{
			"STOP auditing its internal boilerplate immediately",
			"FORBID dispatching deep-audit intents into",
			"ALWAYS surfaces here",
			"Author logic is < 1%",
		} {
			if strings.Contains(tmpl, banned) {
				t.Errorf("prompt %q still contains brittle absolute %q", name, banned)
			}
		}
	}

	// Verify capture-only & routine-verified distinctions exist in planner & worker
	for _, want := range []string{"Capture / dump / plaintext recovery", "Routine-verified", "multiple encodings"} {
		if !strings.Contains(rePlannerDefaultTmpl, want) {
			t.Errorf("planner prompt missing goal-matched criterion %q", want)
		}
	}
	for _, want := range []string{"3-Question Decision Gate", "linker_cluster", "Routine-verified", "captures / dumps without a checker"} {
		if !strings.Contains(reWorkerDefaultTmpl, want) {
			t.Errorf("worker prompt missing %q", want)
		}
	}

	// Verify profile context block reflects honest Python solver isolation status
	profBlock := reProfileContextBlock(re.Profile{Objective: re.ObjectiveCTF, NetworkPolicy: "offline"})
	if !strings.Contains(profBlock, "Python solver boundary:") {
		t.Errorf("reProfileContextBlock missing Python solver boundary line: %q", profBlock)
	}
}

// TestREAnnotationAndProveGoal_PGProvenanceEnforcement runs end-to-end against
// PostgreSQL (when ARTEX_CONFIG / ARTEX_PG_DSN is set), verifying:
//   - lightweight hypothesis annotation at a bare VA succeeds;
//   - verified annotation with only a VA or an inferred fact:<id> is rejected;
//   - verified annotation citing an observed recorded_activity fact:<id> succeeds;
//   - prove_goal refuses source="inference" even if confidence="observed", and
//     closes a capture-recovery goal with an observed recorded_activity fact.
func TestREAnnotationAndProveGoal_PGProvenanceEnforcement(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("RE provenance E2E", "Recover plaintext from capture without executable checker", db.TaskCreateOptions{
		Domain:    re.DomainRE,
		REProfile: re.Profile{Objective: re.ObjectiveProtocolFormat},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	// Ingest a benign artifact into blob store + DB
	blobs := re.NewBlobStore(t.TempDir())
	raw := re.BuildBenignPE64Fixture()
	if _, _, err := blobs.Put(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	insp, err := re.InspectBytes(raw, "capture_fixture.dll")
	if err != nil {
		t.Fatal(err)
	}
	art, err := d.UpsertREArtifact(insp, task.ID, "primary", "test", nil)
	if err != nil {
		t.Fatal(err)
	}

	exp := d.Exploration(task.ExplorationID)
	goalID := addGuardNode(t, exp, db.KindGoal, map[string]any{"text": "Recover plaintext from capture stream"}, "open")
	intentID := addGuardNode(t, exp, db.KindIntent, map[string]any{"summary": "Decode capture stream at offset 0x400"}, "running")
	// Record an actual tool activity on this intent so record_fact can corroborate evidence verbatim!
	evLine := "capture_decode offset=0x400 crc32_ok=true plaintext=HELLO_CAPTURE"
	actID, err := exp.AppendActivity(db.Activity{
		NodeID:   &intentID,
		Kind:     "tool_result",
		Tool:     "re_python_solve",
		Summary:  "decoded capture",
		Detail:   evLine,
		Metadata: buildREActivityMeta("re_python_solve", art.ID, "", evLine),
	})
	if err != nil {
		t.Fatalf("AppendActivity failed: %v", err)
	}

	workerTS := NewToolSet(exp, "worker-re")
	workerTS.SetTaskID(task.ID)
	workerTS.SetOwnerNode(intentID)
	workerTS.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveProtocolFormat}, d, blobs)

	// 1. Lightweight hypothesis annotation with only a VA MUST succeed
	resHyp := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x180001000","comment":"Suspect decoder helper","status":"hypothesis"}`, art.ID,
	))
	if resHyp.IsError {
		t.Fatalf("expected lightweight hypothesis annotation to succeed, got error: %s", resHyp.Flatten())
	}

	// 2. Verified annotation with ONLY a VA MUST fail
	resBareVerified := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x180001000","comment":"Definitely the checker","status":"verified"}`, art.ID,
	))
	if !resBareVerified.IsError {
		t.Fatalf("expected verified annotation without evidence_ref to fail, got: %s", resBareVerified.Flatten())
	}

	// 3. Verified annotation citing bare VA as evidence_ref MUST fail
	resVAVerified := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x180001000","comment":"Definitely the checker","status":"verified","evidence_ref":"0x180001000"}`, art.ID,
	))
	if !resVAVerified.IsError {
		t.Fatalf("expected verified annotation with bare VA evidence_ref to fail, got: %s", resVAVerified.Flatten())
	}

	// 4. Record an inferred (unverified) fact -> verified annotation citing it MUST fail
	inferredRes := callGuardTool(t, workerTS.recordFact(), `{"summary":"Guessed XOR key is 0x42","confidence":"inferred","source":"inference"}`)
	if inferredRes.IsError {
		t.Fatalf("record_fact inferred failed: %s", inferredRes.Flatten())
	}
	inferredFactID := parseRecordedFactID(t, inferredRes.Flatten())
	resInferredRef := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x180001000","comment":"Claiming verified via inferred fact","status":"verified","evidence_ref":"fact:%d"}`, art.ID, inferredFactID,
	))
	if !resInferredRef.IsError {
		t.Fatalf("expected verified annotation citing inferred fact:%d to fail, got: %s", inferredFactID, resInferredRef.Flatten())
	}

	// 5. Record a genuine observed tool_output fact quoting recorded activity -> verified annotation MUST succeed!
	verRes := callGuardTool(t, workerTS.recordFact(), fmt.Sprintf(
		`{"summary":"Recovered HELLO_CAPTURE from offset 0x400 with valid CRC32","confidence":"observed","source":"tool_output","evidence":%q}`, evLine,
	))
	if verRes.IsError {
		t.Fatalf("record_fact verified failed: %s", verRes.Flatten())
	}
	verifiedFactID := parseRecordedFactID(t, verRes.Flatten())

	resGoodAnn := callGuardTool(t, workerTS.reAnnotate(), fmt.Sprintf(
		`{"artifact_id":%d,"va":"0x180001000","renamed_to":"decode_stream","comment":"Verified capture stream transform with CRC32 match","status":"verified","evidence_ref":"fact:%d, activity:%d"}`, art.ID, verifiedFactID, actID,
	))
	if resGoodAnn.IsError {
		t.Fatalf("expected verified annotation citing observed recorded_activity fact:%d + activity:%d to succeed, got: %s", verifiedFactID, actID, resGoodAnn.Flatten())
	}

	// 6. prove_goal refuses source="inference" even if confidence="observed", and closes the capture goal via verifiedFactID!
	forgedInferenceFact := addGuardNode(t, exp, db.KindFact, map[string]any{
		"summary":    "Inference dressed as observed",
		"confidence": "observed",
		"source":     "inference",
		"provenance": factProvenanceRecorded,
	}, "confirmed")

	plannerTS := NewToolSet(exp, "planner")
	plannerTS.SetTaskID(task.ID)
	plannerTS.SetDomain(re.DomainRE, re.Profile{Objective: re.ObjectiveProtocolFormat}, d, blobs)

	resForge := callGuardTool(t, plannerTS.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"attempt"}`, goalID, forgedInferenceFact))
	if !resForge.IsError || !strings.Contains(resForge.Flatten(), `source "inference"`) {
		t.Fatalf("expected prove_goal to refuse source=\"inference\" fact, got IsError=%v %q", resForge.IsError, resForge.Flatten())
	}

	resClose := callGuardTool(t, plannerTS.proveGoal(), fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d,"reason":"Capture plaintext recovered with reproducible transform and valid CRC32"}`, goalID, verifiedFactID))
	if resClose.IsError || !plannerTS.GoalMet {
		t.Fatalf("expected capture goal to close cleanly with observed tool_output fact, got IsError=%v GoalMet=%v %q", resClose.IsError, plannerTS.GoalMet, resClose.Flatten())
	}
}

func parseRecordedFactID(t *testing.T, text string) int64 {
	t.Helper()
	// Formats: "fact recorded: 123" or JSON {"id":123}
	if strings.Contains(text, "fact recorded:") {
		fields := strings.Fields(text)
		for i, f := range fields {
			if f == "recorded:" && i+1 < len(fields) {
				id, err := strconv.ParseInt(strings.TrimRight(fields[i+1], ",.;)"), 10, 64)
				if err == nil && id > 0 {
					return id
				}
			}
		}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err == nil {
		if idf, ok := m["id"].(float64); ok && idf > 0 {
			return int64(idf)
		}
	}
	t.Fatalf("could not parse recorded fact id from %q", text)
	return 0
}
