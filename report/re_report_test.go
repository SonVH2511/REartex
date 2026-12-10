package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func TestMarkdown_PentestUnchangedAndRETemplates(t *testing.T) {
	now := time.Date(2026, 11, 26, 19, 0, 0, 0, time.UTC)

	// 1. Default / Pentest domain keeps exact Pentest heading and behavior
	ptOut := Markdown(Input{
		Title:       "Web Engagement",
		Goal:        "Assess https://example.com",
		GeneratedAt: now,
		AssetCounts: map[string]int{"service": 2},
	})
	if !strings.HasPrefix(ptOut, "# Penetration Test Report — Web Engagement\n") {
		t.Fatalf("unexpected Pentest report header: %s", ptOut)
	}

	// 2. RE Program Documentation omits IOCs when IncludeIOCs=false
	va := uint64(0x180001000)
	rva := uint64(0x1000)
	fo := uint64(0x400)
	factPayload, _ := json.Marshal(map[string]any{
		"summary":                "Export fixture_add adds rcx + rdx and returns via eax",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "recorded_activity",
		"provenance_activity_id": 7,
		"evidence":               "0x180001000: lea eax, [rcx+rdx]; ret",
	})
	reDoc := Markdown(Input{
		Domain:      re.DomainRE,
		REProfile:   re.Profile{Objective: re.ObjectiveSoftwareRE},
		Title:       "libcodec Architecture Study",
		Goal:        "Document exported functions and calling convention",
		GeneratedAt: now,
		Artifacts: []re.Artifact{
			{
				ID: 1, Filename: "fixture.dll", Format: "pe", Arch: "x86_64", Bits: 64, Size: 4096,
				SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				Hashes: re.Hashes{SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", MD5: "deadbeef"},
			},
		},
		VerifiedFacts: []*db.Node{{ID: 10, Kind: db.KindFact, State: "confirmed", Payload: factPayload}},
		Annotations: []re.Annotation{
			{
				ArtifactID: 1, VA: &va, RVA: &rva, FileOffset: &fo,
				RenamedTo: "add_i32", Comment: "Confirmed arithmetic leaf",
				Status: re.StateVerified, EvidenceRef: "fact:10",
			},
		},
	})
	if !strings.Contains(reDoc, "# Reverse Engineering Program Documentation — libcodec Architecture Study") {
		t.Fatalf("missing RE documentation title: %s", reDoc)
	}
	if strings.Contains(reDoc, "Indicators of Compromise") {
		t.Fatalf("IOC section should NOT appear on non-malware software_re report")
	}
	if !strings.Contains(reDoc, "VA `0x180001000`") || !strings.Contains(reDoc, "RVA `0x1000`") || !strings.Contains(reDoc, "Offset `0x400`") {
		t.Fatalf("expected VA/RVA/Offset coordinates in RE report: %s", reDoc)
	}
	if !strings.Contains(reDoc, "### 2.1 Verified Observations") || !strings.Contains(reDoc, "activity #7") || !strings.Contains(reDoc, "fact #10") {
		t.Fatalf("expected traceable provenance in Verified Observations:\n%s", reDoc)
	}
	if !strings.Contains(reDoc, "### 3.1 Verified Conclusions (Traceable Evidence)") || !strings.Contains(reDoc, "`fact:10`") {
		t.Fatalf("expected verified annotation under 3.1 with fact:10 ref:\n%s", reDoc)
	}

	// 3. Defensive Malware objective includes IOC section
	malDoc := Markdown(Input{
		Domain:      re.DomainRE,
		REProfile:   re.Profile{Objective: re.ObjectiveMalwareDefense},
		Title:       "Triage Sample",
		Goal:        "Extract defensive IOCs",
		GeneratedAt: now,
		Artifacts: []re.Artifact{
			{
				ID: 2, Filename: "sample.bin", Format: "pe", Arch: "x86_64", Bits: 64, Size: 1024,
				SHA256: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
				Hashes: re.Hashes{SHA256: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", ImpHash: "11223344"},
			},
		},
	})
	if !strings.Contains(malDoc, "Defensive Indicators of Compromise") {
		t.Fatalf("expected IOC section on malware_defensive report: %s", malDoc)
	}
}

func TestMarkdown_REProvenanceSeparationAndLegacyLabels(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	va1 := uint64(0x5cba30)
	va2 := uint64(0x5cc100)

	mkFact := func(id int64, state string, m map[string]any) *db.Node {
		b, _ := json.Marshal(m)
		return &db.Node{ID: id, Kind: db.KindFact, State: state, Payload: b}
	}

	// Deliberately feed ALL facts through VerifiedFacts as well as Facts to prove
	// the renderer itself cannot be tricked into promoting inferred or legacy records.
	factInferred := mkFact(101, "confirmed", map[string]any{
		"summary":         "Candidate flag might be FLAG{guessed_from_string}",
		"confidence":      "inferred",
		"source":          "inference",
		"provenance":      "unverified",
		"provenance_note": "no recorded activity quoted the candidate",
	})
	factLegacyMissingAll := mkFact(102, "confirmed", map[string]any{
		"summary": "Legacy note saved without confidence, source, or provenance",
	})
	factLegacyMissingProv := mkFact(103, "confirmed", map[string]any{
		"summary":    "Legacy observed fact missing provenance field",
		"confidence": "observed",
		"source":     "tool_output",
	})
	factVerified := mkFact(104, "confirmed", map[string]any{
		"summary":                "Full checker accepted candidate and rejected 1-byte negative control",
		"confidence":             "observed",
		"source":                 "tool_output",
		"provenance":             "recorded_activity",
		"provenance_activity_id": 88,
		"evidence":               "unicorn_run: accept=1 neg_ctrl=0",
	})

	md := Markdown(Input{
		Domain:      re.DomainRE,
		REProfile:   re.Profile{Objective: re.ObjectiveCTF},
		Title:       "Provenance Audit Fixture",
		Goal:        "Verify honest epistemic labeling",
		GeneratedAt: now,
		Facts:       []*db.Node{factInferred, factLegacyMissingAll, factLegacyMissingProv, factVerified},
		VerifiedFacts: []*db.Node{
			// Even if a caller accidentally passes inferred/legacy here, renderer must bucket them properly.
			factInferred, factLegacyMissingAll, factVerified,
		},
		Annotations: []re.Annotation{
			{
				ArtifactID: 1, VA: &va1, RenamedTo: "suspected_checker",
				Comment: "Hypothesis anchored only to VA", Status: re.StateHypothesis,
			},
			{
				// Legacy DB row marked verified without traceable evidence_ref
				ArtifactID: 1, VA: &va1, RenamedTo: "legacy_ungrounded",
				Comment: "Legacy verified note with only a VA", Status: re.StateVerified, EvidenceRef: "",
			},
			{
				ArtifactID: 1, VA: &va2, RenamedTo: "real_checker",
				Comment: "Confirmed via Unicorn full-checker + negative control", Status: re.StateVerified, EvidenceRef: "fact:104",
			},
		},
	})

	sec21Idx := strings.Index(md, "### 2.1 Verified Observations")
	sec22Idx := strings.Index(md, "### 2.2 Analytical Inferences & Unverified Notes")
	sec23Idx := strings.Index(md, "### 2.3 Legacy / Unprovenanced Records (Missing Provenance)")
	sec31Idx := strings.Index(md, "### 3.1 Verified Conclusions (Traceable Evidence)")
	sec32Idx := strings.Index(md, "### 3.2 Observations & Hypotheses (Unverified Working Notes)")

	if sec21Idx < 0 || sec22Idx < 0 || sec23Idx < 0 || sec31Idx < 0 || sec32Idx < 0 {
		t.Fatalf("expected all 5 provenance sections in Markdown:\n%s", md)
	}

	sec21 := md[sec21Idx:sec22Idx]
	sec22 := md[sec22Idx:sec23Idx]
	sec23 := md[sec23Idx:sec31Idx]
	sec31 := md[sec31Idx:sec32Idx]
	sec32 := md[sec32Idx:]

	// Verified Observations must ONLY hold fact #104 with traceable activity #88 and evidence
	if !strings.Contains(sec21, "Full checker accepted candidate") || !strings.Contains(sec21, "activity #88") || !strings.Contains(sec21, "unicorn_run: accept=1 neg_ctrl=0") {
		t.Fatalf("section 2.1 missing valid verified observation details:\n%s", sec21)
	}
	for _, forbidden := range []string{"FLAG{guessed_from_string}", "Legacy note saved without", "Legacy observed fact missing"} {
		if strings.Contains(sec21, forbidden) {
			t.Fatalf("section 2.1 MUST NOT contain %q:\n%s", forbidden, sec21)
		}
	}

	// Inferred fact must live in 2.2 with inferred/unverified labels
	if !strings.Contains(sec22, "FLAG{guessed_from_string}") || !strings.Contains(sec22, "[inferred / inference · provenance: unverified") {
		t.Fatalf("section 2.2 missing inferred fact with honest labels:\n%s", sec22)
	}

	// Legacy facts must live in 2.3 with explicit unknown (NEVER fabricated observed/tool_output)
	if !strings.Contains(sec23, "[unknown / unknown · provenance: unknown · fact #102]") {
		t.Fatalf("section 2.3 must preserve unknown labels for bare legacy fact:\n%s", sec23)
	}
	if !strings.Contains(sec23, "[observed / tool_output · provenance: unknown · fact #103]") {
		t.Fatalf("section 2.3 must preserve provenance: unknown for legacy fact missing provenance:\n%s", sec23)
	}

	// Annotations: only fact:104-backed conclusion in 3.1; hypothesis & legacy ungrounded row in 3.2
	if !strings.Contains(sec31, "real_checker") || !strings.Contains(sec31, "`fact:104`") {
		t.Fatalf("section 3.1 missing verified annotation:\n%s", sec31)
	}
	if strings.Contains(sec31, "suspected_checker") || strings.Contains(sec31, "legacy_ungrounded") {
		t.Fatalf("section 3.1 MUST NOT contain hypothesis or ungrounded legacy verified annotation:\n%s", sec31)
	}
	if !strings.Contains(sec32, "suspected_checker") || !strings.Contains(sec32, "unprovenanced_verified (legacy)") {
		t.Fatalf("section 3.2 missing hypothesis or legacy flag:\n%s", sec32)
	}
}
