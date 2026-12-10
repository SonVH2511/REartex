package re

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClassifyFactPayload_StrictProvenanceSeparation(t *testing.T) {
	mustJSON := func(m map[string]any) []byte {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// 1. Inferred fact must stay inference_or_unverified even if provenance is recorded_activity
	inferred := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":    "Likely key schedule constant",
		"confidence": "inferred",
		"source":     "inference",
		"provenance": "unverified",
	}))
	if inferred.Tier != FactTierInference {
		t.Fatalf("inferred fact: got tier=%q want %q", inferred.Tier, FactTierInference)
	}

	// 2. Legacy fact missing confidence/source/provenance must NOT default to observed/tool_output
	legacyBare := ClassifyFactPayload(mustJSON(map[string]any{
		"summary": "Legacy note from earlier release",
	}))
	if legacyBare.Tier != FactTierUnprovenanced {
		t.Fatalf("legacy bare fact: got tier=%q want %q", legacyBare.Tier, FactTierUnprovenanced)
	}
	if legacyBare.Confidence != "" || legacyBare.Source != "" || legacyBare.Provenance != "" {
		t.Fatalf("legacy bare fact must keep empty fields (never fabricate): %+v", legacyBare)
	}

	// 3. Legacy fact with observed+tool_output but missing provenance stays missing_provenance
	legacyNoProv := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":    "Observed earlier without provenance field",
		"confidence": "observed",
		"source":     "tool_output",
	}))
	if legacyNoProv.Tier != FactTierUnprovenanced {
		t.Fatalf("legacy missing provenance: got tier=%q want %q", legacyNoProv.Tier, FactTierUnprovenanced)
	}

	// 4. Target-response / captured-traffic fact is NOT an authoritative verified observation
	targetResp := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":    "Banner says admin granted",
		"confidence": "observed",
		"source":     "target_response",
		"provenance": "captured_traffic",
	}))
	if targetResp.Tier != FactTierInference {
		t.Fatalf("target_response fact: got tier=%q want %q", targetResp.Tier, FactTierInference)
	}

	// 5. Verified recorded tool_output observation passes
	verified := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":                "Checker accepted candidate and rejected 1-byte mutation",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "recorded_activity",
		"provenance_activity_id": 42,
		"evidence":               "accept=1, neg_ctrl=0",
	}))
	if verified.Tier != FactTierVerified || verified.ProvenanceActivityID != 42 || verified.Evidence == "" {
		t.Fatalf("valid verified fact misclassified: %+v", verified)
	}

	// 6. Operator-provided observed input also qualifies as verified
	opInput := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":    "Operator supplied firmware load address 0x08000000",
		"confidence": "observed",
		"source":     "operator_input",
		"provenance": "operator_input",
	}))
	if opInput.Tier != FactTierVerified {
		t.Fatalf("operator_input fact: got tier=%q want %q", opInput.Tier, FactTierVerified)
	}

	// 7. External-brain API observed tool_output fact (provenance="verified_activity") also qualifies as verified
	extBrainVerified := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":                "Verified via REartex /re/solve activity",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "verified_activity",
		"provenance_activity_id": 398,
	}))
	if extBrainVerified.Tier != FactTierVerified {
		t.Fatalf("external-brain verified_activity fact: got tier=%q want %q", extBrainVerified.Tier, FactTierVerified)
	}

	// 8. External-brain operator fact (provenance="operator") also qualifies as verified
	extBrainOp := ClassifyFactPayload(mustJSON(map[string]any{
		"summary":    "Operator note via external brain",
		"confidence": "observed",
		"source":     "operator_input",
		"provenance": "operator",
	}))
	if extBrainOp.Tier != FactTierVerified {
		t.Fatalf("external-brain operator fact: got tier=%q want %q", extBrainOp.Tier, FactTierVerified)
	}
}

func TestValidateREFactForGoal_UnifiedProvenanceAndErrorGate(t *testing.T) {
	mustJSON := func(m map[string]any) []byte {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	prof := Profile{Objective: ObjectiveCTF}
	goal := "Recover and verify the accepted flag for crackme.exe"

	// 1. External self-reported activity CANNOT close an executable checker goal.
	extFact := mustJSON(map[string]any{
		"summary":          "Final checker accepted flag and rejected 1-byte mutation",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "external_reported_activity",
		"execution_origin": ExecOriginExternal,
		"evidence":         "checker_verified accept=1 neg_ctrl=0",
	})
	if err := ValidateREFactForGoal(goal, prof, extFact, "python_custom", "accept=1 neg_ctrl=0", "verified"); err == nil || !strings.Contains(err.Error(), "external_reported") {
		t.Fatalf("expected external_reported fact to be rejected for checker goal, got err=%v", err)
	}

	// 2. Failed/timed-out backend activity (activity_is_error=true) CANNOT close checker or capture goals.
	errFact := mustJSON(map[string]any{
		"summary":           "Final checker run timed out after 180s",
		"confidence":        "observed",
		"source":            "tool_output",
		"provenance":        "verified_activity",
		"execution_origin":  ExecOriginBackend,
		"activity_is_error": true,
		"evidence":          "checker_verified accept=1 neg_ctrl=0",
	})
	if err := ValidateREFactForGoal(goal, prof, errFact, "re_python_solve", "timeout", "timed out"); err == nil || !strings.Contains(err.Error(), "activity_is_error") {
		t.Fatalf("expected error/timeout activity to be rejected for checker goal, got err=%v", err)
	}
	capGoal := "Recover decrypted payload from capture.bin (no executable checker)"
	if err := ValidateREFactForGoal(capGoal, Profile{Objective: ObjectiveForensics}, errFact, "re_python_solve", "offset=0x40 decode crc ok", "timeout"); err == nil || !strings.Contains(err.Error(), "activity_is_error") {
		t.Fatalf("expected error/timeout activity to be rejected for capture goal, got err=%v", err)
	}

	// 3. Successful backend_executed verification passes cleanly.
	okFact := mustJSON(map[string]any{
		"summary":          "Unmodified final checker accepted candidate and rejected 1-byte mutation",
		"confidence":       "observed",
		"source":           "tool_output",
		"provenance":       "verified_activity",
		"execution_origin": ExecOriginBackend,
		"evidence":         "checker_verified accept=1 neg_ctrl=0",
	})
	if err := ValidateREFactForGoal(goal, prof, okFact, "re_python_solve", "accept=1 neg_ctrl=0", "verified"); err != nil {
		t.Fatalf("expected successful backend verification to pass, got err=%v", err)
	}
}

func TestValidateAnnotation_CoordinateVsTraceableEvidence(t *testing.T) {
	va := uint64(0x5cba30)

	// 1. Lightweight working hypothesis with only a VA MUST succeed (no evidence_ref needed)
	if err := ValidateAnnotation(Annotation{
		ArtifactID: 1,
		VA:         &va,
		Comment:    "Suspect this function is the real checker",
		Status:     StateHypothesis,
	}); err != nil {
		t.Fatalf("expected lightweight hypothesis annotation at VA to succeed, got: %v", err)
	}

	// 2. Observation with only a VA MUST succeed
	if err := ValidateAnnotation(Annotation{
		ArtifactID: 1,
		VA:         &va,
		Comment:    "Reads 32 bytes from stdin before calling sub_5cc100",
		Status:     StateObservation,
	}); err != nil {
		t.Fatalf("expected observation annotation at VA to succeed, got: %v", err)
	}

	// 3. Verified annotation with ONLY a VA (empty evidence_ref) MUST fail
	if err := ValidateAnnotation(Annotation{
		ArtifactID: 1,
		VA:         &va,
		Comment:    "This is definitely the real checker",
		Status:     StateVerified,
	}); err == nil {
		t.Fatalf("expected verified annotation with only a VA and empty evidence_ref to be rejected")
	}

	// 4. Verified annotation citing a bare VA string as evidence_ref MUST fail
	if err := ValidateAnnotation(Annotation{
		ArtifactID:  1,
		VA:          &va,
		Comment:     "This is definitely the real checker",
		Status:      StateVerified,
		EvidenceRef: "0x5cba30",
	}); err == nil || !strings.Contains(err.Error(), "not a traceable record reference") {
		t.Fatalf("expected bare VA evidence_ref to be rejected, got: %v", err)
	}

	// 5. Verified annotation citing traceable record IDs MUST pass stateless validation
	if err := ValidateAnnotation(Annotation{
		ArtifactID:  1,
		VA:          &va,
		RenamedTo:   "verify_license",
		Comment:     "Confirmed via recorded Unicorn harness run and negative control",
		Status:      StateVerified,
		EvidenceRef: "fact:42, activity:18",
	}); err != nil {
		t.Fatalf("expected verified annotation with traceable fact/activity refs to pass, got: %v", err)
	}
}

func TestClassifyREGoalProofClass_TriageVsCheckerWordBoundary(t *testing.T) {
	ctf := Profile{Objective: ObjectiveCTF}

	// 1. Triage/format sub-goal naming "FlagApp.exe" must NOT trigger checker_accept via substring "flag"!
	triageGoal := "Identify FlagApp.exe runtime/architecture and venom.paper file format and parsing flow."
	if got := ClassifyREGoalProofClass(triageGoal, ctf); got != REGoalProofBehavior {
		t.Fatalf("triage goal %q: got %q, want %q", triageGoal, got, REGoalProofBehavior)
	}

	// 2. Observed verified triage fact should satisfy the triage goal cleanly
	triageFact, _ := json.Marshal(map[string]any{
		"summary":                "FlagApp.exe is MSVC PE64 with self-debugger; venom.paper is TOILPAPE ChaCha20+ECDSA container",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "verified_activity",
		"provenance_activity_id": 156,
		"evidence":               "magic=TOILPAPE, pubkey@0x141178ea0",
	})
	if err := ValidateREFactForGoal(triageGoal, ctf, triageFact, "re_python_solve", "magic=TOILPAPE", "triage complete"); err != nil {
		t.Fatalf("expected observed triage fact to prove triage goal, got: %v", err)
	}

	// 3. Inferred triage fact MUST still be rejected
	inferredFact, _ := json.Marshal(map[string]any{
		"summary":    "Probably packed with UPX",
		"confidence": "inferred",
		"source":     "inference",
		"provenance": "inference",
	})
	if err := ValidateREFactForGoal(triageGoal, ctf, inferredFact, "", "", ""); err == nil {
		t.Fatalf("expected inferred fact to be rejected even for triage goal")
	}

	// 4. Actual flag/checker goals (even mentioning FlagApp.exe) MUST stay strict checker_accept
	flagGoals := []string{
		"Recover the exact flag accepted by FlagApp.exe using venom.paper",
		"Reverse engineer the validation/decryption logic in FlagApp.exe + venom.paper and recover + verify the exact flag.",
		"Solve the binary",
	}
	for _, g := range flagGoals {
		if got := ClassifyREGoalProofClass(g, ctf); got != REGoalProofCheckerAccept {
			t.Fatalf("flag/CTF goal %q: got %q, want %q", g, got, REGoalProofCheckerAccept)
		}
		// Triage fact without checker verification MUST still fail on flag goals
		if err := ValidateREFactForGoal(g, ctf, triageFact, "re_python_solve", "", ""); err == nil {
			t.Fatalf("expected triage-only fact to be rejected for checker goal %q", g)
		}
	}
}
