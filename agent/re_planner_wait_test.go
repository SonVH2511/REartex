package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/re"
)

func TestREPlannerRoundInputAndTools_AllowWaitWithoutContradiction(t *testing.T) {
	// 1. RE domain final assembled user prompt must NOT contradict wait-state rules with
	// the Pentest hard-floor ("must produce at least one intent").
	rePrompt := plannerRoundInputForDomain(re.DomainRE, "LEAD", "\n[situation]", "", "Recover verified flag", "")
	for _, forbidden := range []string{
		"Hard floor:",
		"this round must produce at least one intent advancing toward the goal",
		"Only when open/running intents are already advancing, or the goal is met, may this round produce no new intents",
	} {
		if strings.Contains(rePrompt, forbidden) {
			t.Fatalf("RE planner round input still contains contradictory pentest hard-floor phrase %q", forbidden)
		}
	}
	for _, want := range []string{
		"discriminating test",
		"missing artifact",
		"record_fact",
		"hold the goal open with 0 new intents",
		"do NOT record a duplicate fact",
	} {
		if !strings.Contains(rePrompt, want) {
			t.Errorf("RE planner round input missing %q", want)
		}
	}

	// 2. Pentest default prompt must retain original hard-floor untouched.
	pentestPrompt := plannerRoundInput("LEAD", "\n[situation]", "", "Find SQLi", "")
	if !strings.Contains(pentestPrompt, "Hard floor:") {
		t.Fatalf("Pentest plannerRoundInput unexpectedly lost Hard floor instruction")
	}

	// 3. REPlannerTools() MUST include record_fact so the planner can persist waiting/blocked
	// conditions when instructed to wait instead of emitting duplicate intents.
	ts := &ToolSet{worker: "planner"}
	tools := ts.REPlannerTools()
	foundRecordFact := false
	for _, tl := range tools {
		if tl.Name() == "record_fact" {
			foundRecordFact = true
			break
		}
	}
	if !foundRecordFact {
		t.Fatalf("REPlannerTools() is missing record_fact; planner prompt instructs calling record_fact to record waiting conditions")
	}
}

func TestREProviderGuidanceAligned_GhidraAllowedForStandardPEWhenIDAAbsent(t *testing.T) {
	ts := &ToolSet{worker: "work#1"}
	runTool := ts.reRunStaticProvider()
	desc := runTool.Description()
	if strings.Contains(strings.ToLower(desc), "ghidra' only for") ||
		strings.Contains(strings.ToLower(desc), "'ghidra' only for") {
		t.Fatalf("re_run_static_provider description still restricts ghidra exclusively to ROMs/exotic archs: %s", desc)
	}
	if !strings.Contains(desc, "when IDA is unavailable or Ghidra is already indexed") {
		t.Fatalf("re_run_static_provider description should explicitly allow ghidra on standard PE/ELF/Mach-O when IDA is unavailable or Ghidra is already indexed")
	}

	rawSkill, err := os.ReadFile(filepath.Join("..", "skills", "re-methodology", "SKILL.md"))
	if err != nil {
		t.Fatalf("read re-methodology skill: %v", err)
	}
	skillTxt := string(rawSkill)
	if strings.Contains(strings.ToLower(skillTxt), "ghidra only for") || strings.Contains(skillTxt, "Reserve `provider=\"ghidra\"` for game console ROMs") {
		t.Fatalf("re-methodology/SKILL.md still restricts ghidra to ROMs/exotic ISAs only")
	}
	if !strings.Contains(skillTxt, "whenever IDA is unavailable or Ghidra is already indexed") {
		t.Fatalf("re-methodology/SKILL.md should align with prompt allowing ghidra on standard PE/ELF/Mach-O when IDA is unavailable or Ghidra is already indexed")
	}

	for name, tmpl := range map[string]string{
		"rePlannerDefaultTmpl":   rePlannerDefaultTmpl,
		"reWorkerDefaultTmpl":    reWorkerDefaultTmpl,
		"reMainAgentDefaultTmpl": reMainAgentDefaultTmpl,
		"reSoloDefaultTmpl":      reSoloDefaultTmpl,
	} {
		if strings.Contains(strings.ToLower(tmpl), "ghidra` only for") || strings.Contains(strings.ToLower(tmpl), "'ghidra' only for") {
			t.Errorf("%s still restricts ghidra to ROMs only", name)
		}
	}
}
