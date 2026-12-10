package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func nodeWithSummary(id int64, summary string) *db.Node {
	payload, _ := json.Marshal(map[string]any{"summary": summary})
	return &db.Node{ID: id, Kind: db.KindIntent, State: "done", Payload: payload}
}

func TestDetectStagnation(t *testing.T) {
	done := []*db.Node{
		nodeWithSummary(10, "Enumerate endpoints on https://target.example.com/api/v2"),
		nodeWithSummary(22, "Enumerate endpoints on https://target.example.com/api/v3"),
		nodeWithSummary(35, "enumerate endpoints on https://target.example.com/api/v9"),
		nodeWithSummary(40, "Review authentication flow for token replay"),
	}
	if got := detectStagnation(done, nil); len(got) != 1 {
		t.Fatalf("expected 1 stagnating direction, got %d: %+v", len(got), got)
	} else if got[0]["repeats"] != 3 {
		t.Fatalf("repeats=%v want 3", got[0]["repeats"])
	}

	// a finding produced after the first repeat disarms the direction
	findingPayload, _ := json.Marshal(map[string]any{"summary": "IDOR found"})
	findings := []*db.Node{{ID: 25, Kind: db.KindFinding, Payload: findingPayload}}
	if got := detectStagnation(done, findings); len(got) != 0 {
		t.Fatalf("expected no stagnation once a finding exists, got %+v", got)
	}

	// below the repeat threshold: nothing
	if got := detectStagnation(done[:2], nil); len(got) != 0 {
		t.Fatalf("expected no stagnation below threshold, got %+v", got)
	}
}

func factNode(id int64, fields map[string]any) *db.Node {
	payload, _ := json.Marshal(fields)
	return &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: payload}
}

func TestDetectREProgressAndStagnation(t *testing.T) {
	done := []*db.Node{
		nodeWithSummary(10, "Verify Montgomery curve routine 1"),
		nodeWithSummary(20, "Verify Montgomery curve routine 2"),
		nodeWithSummary(30, "Verify Montgomery curve routine 3"),
	}

	// 1. Without math_model or finding, repeated finished intents flag stagnation.
	rep0 := detectREProgressAndStagnation(done, nil, nil, nil, nil)
	if len(rep0.StaleDirections) != 1 {
		t.Fatalf("expected 1 stale direction without progress facts, got %+v", rep0.StaleDirections)
	}

	// 2. A verified math_model posted after firstID disarms cross-intent stagnation even with 0 findings.
	modelFact := factNode(25, map[string]any{
		"fact_type":        "math_model",
		"summary":          "Verified 4-limb CIOS model on boundary vectors",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "verified_activity",
		"execution_origin": "backend_executed",
	})
	rep1 := detectREProgressAndStagnation(done, nil, nil, []*db.Node{modelFact}, nil)
	if len(rep1.StaleDirections) != 0 {
		t.Fatalf("math_model should disarm cross-intent stagnation, got %+v", rep1.StaleDirections)
	}
	if rep1.Signals["math_models"] != 1 || rep1.Signals["backend_executed_facts"] != 1 {
		t.Fatalf("unexpected RE progress signals: %+v", rep1.Signals)
	}

	// 3. In-intent spinning: one running intent (#230) yielding 2 negative facts without a newer math_model.
	runningPayload, _ := json.Marshal(map[string]any{"summary": "Solve modular recurrence"})
	running := []*db.Node{{ID: 230, Kind: db.KindIntent, State: "running", Payload: runningPayload}}
	f231 := factNode(231, map[string]any{
		"fact_type":        "dead_end",
		"summary":          "Ruled out simple XOR/add combos",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "external_reported_activity",
		"execution_origin": "external_reported",
		"scope":            map[string]any{"single_byte_xor": "0..255"},
	})
	f232 := factNode(232, map[string]any{
		"fact_type":        "dead_end",
		"summary":          "BSGS ruled out",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "external_reported_activity",
		"execution_origin": "external_reported",
		// intentionally missing scope -> unscoped_warning=true
	})
	// Pass yields in descending order to verify order-independence.
	rep2 := detectREProgressAndStagnation(nil, running, nil, []*db.Node{f232, f231}, map[int64][]int64{
		230: {232, 231},
	})
	if len(rep2.SpinningInIntents) != 1 {
		t.Fatalf("expected 1 spinning running intent, got %+v", rep2.SpinningInIntents)
	}
	if rep2.SpinningInIntents[0]["unscoped_warning"] != true || rep2.SpinningInIntents[0]["negative_facts"] != 2 {
		t.Fatalf("unexpected spinning payload: %+v", rep2.SpinningInIntents[0])
	}
	if rep2.Signals["external_reported_facts"] != 2 || rep2.Signals["dead_ends_scoped"] != 1 {
		t.Fatalf("unexpected dead-end/origin counters: %+v", rep2.Signals)
	}

	// 4. A newer VERIFIED math_model (ID 240, placed BEFORE 232/231 in slice) disarms in-intent spinning.
	f240 := factNode(240, map[string]any{
		"fact_type":        "math_model",
		"summary":          "Updated checker equation with boundary condition",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "verified_activity",
		"execution_origin": "backend_executed",
	})
	rep3 := detectREProgressAndStagnation(nil, running, nil, []*db.Node{f240, f232, f231}, map[int64][]int64{
		230: {240, 232, 231},
	})
	if len(rep3.SpinningInIntents) != 0 {
		t.Fatalf("newer verified math_model should disarm in-intent spinning, got %+v", rep3.SpinningInIntents)
	}

	// 5. Astra P1 case A: neg -> verified math_model -> neg -> neg MUST flag spinning again!
	f241 := factNode(241, map[string]any{
		"fact_type": "dead_end",
		"summary":   "New sweep 1 ruled out",
		"scope":     map[string]any{"bound": "2^20"},
	})
	f242 := factNode(242, map[string]any{
		"fact_type": "dead_end",
		"summary":   "New sweep 2 ruled out",
		"scope":     map[string]any{"bound": "2^24"},
	})
	rep4 := detectREProgressAndStagnation(nil, running, nil, []*db.Node{f231, f240, f241, f242}, map[int64][]int64{
		230: {231, 240, 241, 242},
	})
	if len(rep4.SpinningInIntents) != 1 || rep4.SpinningInIntents[0]["negative_facts_since_model"] != 2 {
		t.Fatalf("expected spinning after neg->model->neg->neg, got %+v", rep4.SpinningInIntents)
	}

	// 6. Astra P1 case B: inferred math_model MUST NOT reset dead-end counter!
	fInfModel := factNode(235, map[string]any{
		"fact_type":  "math_model",
		"summary":    "Speculative model",
		"confidence": "inferred",
		"source":     "inference",
		"provenance": "unverified",
	})
	rep5 := detectREProgressAndStagnation(nil, running, nil, []*db.Node{f231, fInfModel, f241}, map[int64][]int64{
		230: {231, 235, 241},
	})
	if len(rep5.SpinningInIntents) != 1 || rep5.SpinningInIntents[0]["last_verified_progress_id"] != int64(0) {
		t.Fatalf("inferred math_model must not disarm spinning, got %+v", rep5.SpinningInIntents)
	}

	// 7. Astra P1 case C: a finding from ANOTHER intent (not in yieldsOf[230]) MUST NOT silence intent #230!
	otherFindingPayload, _ := json.Marshal(map[string]any{"summary": "Finding from unrelated intent"})
	otherFinding := &db.Node{ID: 500, Kind: db.KindFinding, Payload: otherFindingPayload}
	rep6 := detectREProgressAndStagnation(nil, running, []*db.Node{otherFinding}, []*db.Node{f231, f232}, map[int64][]int64{
		230: {231, 232},
		299: {500},
	})
	if len(rep6.SpinningInIntents) != 1 {
		t.Fatalf("finding in unrelated intent must not silence spinning in intent 230, got %+v", rep6.SpinningInIntents)
	}
}

func TestDecodeRecordFactInput_AcceptsREStructuredFields(t *testing.T) {
	raw := []byte(`{"facts":[{
		"summary":"Verified 4-limb Montgomery model",
		"fact_type":"math_model",
		"confidence":"observed",
		"source":"tool_output",
		"evidence":"obs0=0x0b stage0_end=0x1234",
		"model_ref":"artifact:41",
		"structured":{"domain":"32 raw bytes","observe_first":true},
		"scope":{"vectors":["0x00","0xff","P-1","P"]}
	}]}`)
	in, batch, err := decodeRecordFactInput(raw)
	if err != nil || !batch || len(in.Facts) != 1 {
		t.Fatalf("expected structured RE fields to decode cleanly, batch=%v err=%v", batch, err)
	}
	if in.Facts[0].FactType != "math_model" || in.Facts[0].ModelRef != "artifact:41" || len(in.Facts[0].Structured) == 0 || len(in.Facts[0].Scope) == 0 {
		t.Fatalf("decoded fields missing: %+v", in.Facts[0])
	}
	// Unknown fields must still be refused!
	bad := []byte(`{"facts":[{"summary":"x","unknown_extra_field":1}]}`)
	if _, _, err := decodeRecordFactInput(bad); err == nil {
		t.Fatalf("expected unknown field to be rejected")
	}
}
