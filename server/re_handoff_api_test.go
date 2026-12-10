package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func TestActivityExecutionOriginAndAntiSpoof(t *testing.T) {
	cases := []struct {
		name string
		act  db.Activity
		want string
	}{
		{
			name: "explicit backend metadata",
			act:  db.Activity{Kind: "tool_result", Tool: "custom", Metadata: json.RawMessage(`{"execution_origin":"backend_executed"}`)},
			want: re.ExecOriginBackend,
		},
		{
			name: "explicit external metadata beats backend tool name",
			act:  db.Activity{Kind: "tool_result", Tool: "re_python_solve", ToolUseID: "fake", Metadata: json.RawMessage(`{"execution_origin":"external_reported"}`)},
			want: re.ExecOriginExternal,
		},
		{
			name: "legacy internal engine activity with tool_use_id",
			act:  db.Activity{Kind: "tool_result", Tool: "some_tool", ToolUseID: "call_123"},
			want: re.ExecOriginBackend,
		},
		{
			name: "legacy re_python_solve without tool_use_id",
			act:  db.Activity{Kind: "tool_result", Tool: "re_python_solve"},
			want: re.ExecOriginBackend,
		},
		{
			name: "legacy re_analyze_ida without tool_use_id",
			act:  db.Activity{Kind: "tool_result", Tool: "re_analyze_ida"},
			want: re.ExecOriginBackend,
		},
		{
			name: "legacy external custom tool without tool_use_id (e.g. python_gmpy2_ecm)",
			act:  db.Activity{Kind: "tool_result", Tool: "python_gmpy2_ecm"},
			want: re.ExecOriginExternal,
		},
	}
	for _, tc := range cases {
		if got := activityExecutionOrigin(tc.act); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}

	// Anti-spoof: stamping external_reported overwrites caller-supplied backend_executed.
	spoofed := json.RawMessage(`{"execution_origin":"backend_executed","custom":7}`)
	stamped := stampExecutionOrigin(spoofed, re.ExecOriginExternal)
	var m map[string]any
	if err := json.Unmarshal(stamped, &m); err != nil {
		t.Fatal(err)
	}
	if m["execution_origin"] != re.ExecOriginExternal || m["custom"] != float64(7) {
		t.Fatalf("unexpected stamped metadata: %s", string(stamped))
	}
}

func TestRenderHandoffMarkdown_CompactAndNoSVG(t *testing.T) {
	hp := handoffPayload{
		TaskID:        14,
		Name:          "Synthetic Checker",
		Domain:        "re",
		Status:        "paused",
		StoredStatus:  "running",
		Paused:        true,
		Goal:          "Recover verified flag",
		SolverEnvLine: "Python 3.13.0; installed: [gmpy2, z3-solver]; missing: [fpylll, sagemath]",
		ResumeRules:   []string{"Do not repeat bounded dead-ends."},
		Goals:         []handoffGoal{{ID: 218, State: "open", Text: "Recover flag"}},
		OpenIntents:   []handoffIntent{{ID: 230, State: "running", Summary: "Solve recurrence"}},
		MathModels: []handoffFact{{
			ID: 229, FactType: "math_model", Tier: re.FactTierVerified, ExecutionOrigin: re.ExecOriginBackend,
			Summary:    "4-limb Montgomery checker",
			ModelRef:   "artifact:99",
			Structured: map[string]any{"domain": "32 raw bytes", "observe_first": true},
		}},
		DeadEnds: []handoffFact{{
			ID: 232, FactType: "dead_end", Tier: re.FactTierExternalReported, ExecutionOrigin: re.ExecOriginExternal,
			Summary: "BSGS tested [0, 2^24)",
			Scope:   map[string]any{"bound": "2^24", "smooth_limit": 400000},
		}},
		FlowGraph: &handoffFlowSummary{
			Title:                "Execution Flow — Synthetic Checker",
			TotalConfirmedStages: 9, BackedConfirmedStages: 9,
			TotalConfirmedEdges: 9, BackedConfirmedEdges: 9,
			Stages: []handoffFlowStage{{ID: "curve", Kind: "real", Status: "confirmed", Title: "8-Stage Checker", VA: "0x140067530"}},
		},
		Skills: []handoffSkillEntry{{
			Name: "re-solvers-and-crypto", Description: "Crypto & RE->Math handoff", APIPath: "/api/skills/re-solvers-and-crypto/files/SKILL.md",
		}},
	}
	md := renderHandoffMarkdown(hp)
	for _, want := range []string{
		"Task #14 Handoff",
		"stored=`running`, paused=`true`",
		"## Math Models (Structured)",
		"## Scoped Dead-Ends",
		`"smooth_limit":400000`,
		"## Execution Flow (SVG omitted)",
		"/api/skills/re-solvers-and-crypto/files/SKILL.md",
		"missing: [fpylll, sagemath]",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown handoff missing %q", want)
		}
	}
	if strings.Contains(md, "<svg") {
		t.Errorf("markdown handoff must not contain inline SVG")
	}
}

func TestCryptoSkillDefaultsToRawBytesAndPreconditionGate(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "skills", "re-solvers-and-crypto", "SKILL.md"))
	if err != nil {
		t.Fatalf("read re-solvers-and-crypto skill: %v", err)
	}
	txt := string(raw)
	for _, marker := range []string{
		"CONFIRMED_PRINTABLE_ASCII = False",
		"## 2B. RE → Math Model Handoff",
		"## 5. Large-Integer Arithmetic, Number Theory & Attack Precondition Gate",
		"## 6. STOP & PIVOT",
		"fact_type=\"dead_end\"",
	} {
		if !strings.Contains(txt, marker) {
			t.Errorf("re-solvers-and-crypto/SKILL.md missing marker %q", marker)
		}
	}
}

func TestBuildHandoffNodeBuckets_LongTask405NodesPreservesLatestModelAndRunningIntent(t *testing.T) {
	originNode := &db.Node{ID: 1, Kind: db.KindFact, State: "origin", Payload: json.RawMessage(`{"goal":"Solve long RE task"}`)}
	goalNode := &db.Node{ID: 2, Kind: db.KindGoal, State: "open", Payload: json.RawMessage(`{"text":"Recover verified flag"}`)}
	runningIntent := &db.Node{ID: 404, Kind: db.KindIntent, State: "running", Payload: json.RawMessage(`{"summary":"Active crypto recovery"}`)}

	// Simulate newest-first page of 200 facts out of >400 total facts (IDs 206..405),
	// with latest scoped dead_end (#403) and latest verified math_model (#405) at the tail.
	var factPage []*db.Node
	for id := int64(405); id >= 206; id-- {
		var payload json.RawMessage
		switch id {
		case 405:
			payload = json.RawMessage(`{"fact_type":"math_model","summary":"Latest 4-limb model #405","confidence":"observed","source":"tool_output","provenance":"verified_activity","execution_origin":"backend_executed","model_ref":"artifact:99","structured":{"vectors":["0x00","P-1","P"]}}`)
		case 403:
			payload = json.RawMessage(`{"fact_type":"dead_end","summary":"Scoped BSGS [0, 2^28)","confidence":"observed","source":"tool_output","provenance":"external_reported_activity","execution_origin":"external_reported","scope":{"bound":"2^28"}}`)
		default:
			payload = json.RawMessage(`{"summary":"older observation"}`)
		}
		factPage = append(factPage, &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: payload})
	}

	buckets := buildHandoffNodeBuckets(handoffBucketInput{
		OriginID:            1,
		OriginNode:          originNode,
		PinnedOpenGoals:     []*db.Node{goalNode},
		GoalPage:            []*db.Node{goalNode},
		PinnedActiveIntents: []*db.Node{runningIntent},
		IntentPage:          []*db.Node{runningIntent},
		FactPage:            factPage,
		HasMoreFacts:        true,
		FactsLimit:          200,
	})
	if len(buckets.OpenIntents) != 1 || buckets.OpenIntents[0].ID != 404 {
		t.Fatalf("running intent #404 missing from handoff: %+v", buckets.OpenIntents)
	}
	if len(buckets.MathModels) != 1 || buckets.MathModels[0].ID != 405 {
		t.Fatalf("latest math_model #405 missing from handoff: %+v", buckets.MathModels)
	}
	if len(buckets.DeadEnds) != 1 || buckets.DeadEnds[0].ID != 403 {
		t.Fatalf("latest dead_end #403 missing from handoff: %+v", buckets.DeadEnds)
	}
	if buckets.Facts[0].ID != 1 || buckets.Facts[0].FactType != "origin" {
		t.Fatalf("origin fact #1 must be preserved even when facts are truncated: first=%+v", buckets.Facts[0])
	}
	if buckets.Pagination["truncated"] != true || buckets.Pagination["next_before_fact_id"] != int64(206) {
		t.Fatalf("expected truncated pagination pointing at 206, got %+v", buckets.Pagination)
	}

	md := renderHandoffMarkdown(handoffPayload{
		TaskID: 14, Name: "LongTask", Domain: "re", Status: "paused", StoredStatus: "running", Paused: true,
		Goals: buckets.Goals, OpenIntents: buckets.OpenIntents, MathModels: buckets.MathModels,
		DeadEnds: buckets.DeadEnds, Facts: buckets.Facts, Pagination: buckets.Pagination,
	})
	for _, want := range []string{"Latest 4-limb model #405", `"vectors":["0x00","P-1","P"]`, "node_detail(405)", "?before_fact_id=206", "Active crypto recovery"} {
		if !strings.Contains(md, want) {
			t.Errorf("long-task markdown handoff missing %q", want)
		}
	}
}

func TestBuildHandoffNodeBuckets_PinnedActiveAndStateClassificationAndIndependentPaging(t *testing.T) {
	originNode := &db.Node{ID: 1, Kind: db.KindFact, State: "origin", Payload: json.RawMessage(`{"goal":"Long RE benchmark"}`)}
	// Oldest open goal (#2) followed by 100 newer met goals (#101..#200).
	openGoal := &db.Node{ID: 2, Kind: db.KindGoal, State: "open", Payload: json.RawMessage(`{"text":"Oldest open goal"}`)}
	var goalPage []*db.Node
	for id := int64(200); id >= 101; id-- {
		goalPage = append(goalPage, &db.Node{ID: id, Kind: db.KindGoal, State: "met", Payload: json.RawMessage(`{"text":"settled goal"}`)})
	}

	// Oldest active intents (#5 running, #6 open) followed by 200 newer intents (#301..#500)
	// including done, blocked, exhausted, stopped, and deleted states.
	runningOld := &db.Node{ID: 5, Kind: db.KindIntent, State: "running", Payload: json.RawMessage(`{"summary":"Oldest still-running intent"}`)}
	openOld := &db.Node{ID: 6, Kind: db.KindIntent, State: "open", Payload: json.RawMessage(`{"summary":"Oldest queued open intent"}`)}
	var intentPage []*db.Node
	intentPage = append(intentPage,
		&db.Node{ID: 504, Kind: db.KindIntent, State: "deleted", Payload: json.RawMessage(`{"summary":"Deleted intent"}`)},
		&db.Node{ID: 503, Kind: db.KindIntent, State: "stopped", Payload: json.RawMessage(`{"summary":"Stopped intent"}`)},
		&db.Node{ID: 502, Kind: db.KindIntent, State: "exhausted", Payload: json.RawMessage(`{"summary":"Exhausted intent"}`)},
		&db.Node{ID: 501, Kind: db.KindIntent, State: "blocked", Payload: json.RawMessage(`{"summary":"Blocked intent"}`)},
	)
	for id := int64(500); id >= 305; id-- {
		intentPage = append(intentPage, &db.Node{ID: id, Kind: db.KindIntent, State: "done", Payload: json.RawMessage(`{"summary":"Done intent"}`)})
	}

	// Oldest single math_model (#10) and dead_end (#11) buried behind 200 normal facts (#601..#800).
	oldModel := &db.Node{ID: 10, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"fact_type":"math_model","summary":"Pinned older math model","confidence":"observed","source":"tool_output","provenance":"verified_activity","execution_origin":"backend_executed"}`)}
	oldDeadEnd := &db.Node{ID: 11, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"fact_type":"dead_end","summary":"Pinned older dead end","scope":{"bound":"2^20"},"execution_origin":"backend_executed"}`)}
	var factPage []*db.Node
	for id := int64(800); id >= 601; id-- {
		factPage = append(factPage, &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"summary":"routine observation"}`)})
	}

	// Case A: ALL streams pinned + ONLY intent history is truncated (facts/goals not truncated).
	buckets := buildHandoffNodeBuckets(handoffBucketInput{
		OriginID:            1,
		OriginNode:          originNode,
		PinnedOpenGoals:     []*db.Node{openGoal},
		GoalPage:            goalPage,
		PinnedActiveIntents: []*db.Node{runningOld, openOld},
		IntentPage:          intentPage,
		PinnedTypedFacts:    []*db.Node{oldModel, oldDeadEnd},
		FactPage:            factPage,
		HasMoreGoals:        false,
		HasMoreIntents:      true,
		HasMoreFacts:        false,
		HasMoreFindings:     false,
		GoalsLimit:          100,
		IntentsLimit:        200,
		FactsLimit:          200,
		FindingsLimit:       200,
	})

	if buckets.OpenGoalsCount != 1 || buckets.Goals[0].ID != 2 || buckets.Goals[0].State != "open" {
		t.Fatalf("pinned open goal #2 lost: openCount=%d first=%+v", buckets.OpenGoalsCount, buckets.Goals[0])
	}
	if len(buckets.OpenIntents) != 2 || buckets.OpenIntents[0].ID != 5 || buckets.OpenIntents[1].ID != 6 {
		t.Fatalf("open_intents must contain ONLY active open/running intents (#5,#6), got %+v", buckets.OpenIntents)
	}
	if len(buckets.InactiveIntents) != 4 {
		t.Fatalf("blocked/exhausted/stopped/deleted must be classified as inactive_intents (4), got %+v", buckets.InactiveIntents)
	}
	wantInactive := map[string]bool{"blocked": false, "exhausted": false, "stopped": false, "deleted": false}
	for _, it := range buckets.InactiveIntents {
		if _, ok := wantInactive[it.State]; ok {
			wantInactive[it.State] = true
		}
	}
	for st, seen := range wantInactive {
		if !seen {
			t.Errorf("inactive_intents missing expected state %q", st)
		}
	}
	if len(buckets.MathModels) != 1 || buckets.MathModels[0].ID != 10 {
		t.Fatalf("pinned older math_model #10 lost: %+v", buckets.MathModels)
	}
	if len(buckets.DeadEnds) != 1 || buckets.DeadEnds[0].ID != 11 {
		t.Fatalf("pinned older dead_end #11 lost: %+v", buckets.DeadEnds)
	}

	// Cursor must point to oldest PAGED intent (305), NOT the pinned running intent (#5),
	// and next_before_fact_id must NOT be set when only intents are truncated.
	if buckets.Pagination["next_before_intent_id"] != int64(305) {
		t.Fatalf("expected next_before_intent_id=305 (from paged history, not pinned #5), got %+v", buckets.Pagination)
	}
	if _, hasFactCursor := buckets.Pagination["next_before_fact_id"]; hasFactCursor {
		t.Fatalf("unexpected next_before_fact_id when only intents are truncated: %+v", buckets.Pagination)
	}

	md := renderHandoffMarkdown(handoffPayload{
		TaskID: 15, Name: "LongHistory", Domain: "re", Status: "running", StoredStatus: "running",
		Goals: buckets.Goals, OpenIntents: buckets.OpenIntents, DoneIntents: buckets.DoneIntents,
		InactiveIntents: buckets.InactiveIntents, MathModels: buckets.MathModels, DeadEnds: buckets.DeadEnds,
		Facts: buckets.Facts, Pagination: buckets.Pagination,
	})
	for _, want := range []string{
		"Oldest open goal",
		"Oldest still-running intent",
		"Pinned older math model",
		"### Blocked / Stopped / Other Inactive Intents",
		"[`blocked`]",
		"[`exhausted`]",
		"[`stopped`]",
		"[`deleted`]",
		"intents=`?before_intent_id=305&intents_limit=200`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown handoff missing %q", want)
		}
	}
	if strings.Contains(md, "<nil>") || strings.Contains(md, "?before_fact_id=") {
		t.Errorf("markdown handoff leaked bogus fact pagination link when only intents were truncated:\n%s", md[:min(len(md), 800)])
	}
}
