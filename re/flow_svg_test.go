package re

import (
	"strings"
	"testing"
)

func TestDefangIOCAndAnalystTempGuard(t *testing.T) {
	if got := DefangIOC("url", "http://198.51.100.7:8443/api/gate?v=1"); got != "hxxp://198[.]51[.]100[.]7:8443/api/gate?v=1" {
		t.Fatalf("url defang mismatch: %q", got)
	}
	if got := DefangIOC("c2", "evil.example.org:443"); got != "evil[.]example[.]org:443" {
		t.Fatalf("c2 defang mismatch: %q", got)
	}
	if got := DefangIOC("hash", "deadbeef"); got != "deadbeef" {
		t.Fatalf("hash should stay untouched: %q", got)
	}
	badIOC := IOC{Kind: "path", Value: `X:\fixture\data\staging\sample\tmp.bin`}
	if err := ValidateIOC(&badIOC); err == nil {
		t.Fatalf("expected analyst staging path to be rejected as victim IOC")
	}
	goodIOC := IOC{Kind: "path", Value: `%LOCALAPPDATA%\InkMeterzxqr\roster.js`}
	if err := ValidateIOC(&goodIOC); err != nil {
		t.Fatalf("expected valid victim path to pass, got: %v", err)
	}
}

func TestRenderFlowGraphSVG_ContractPaletteAndEdges(t *testing.T) {
	fg := FlowGraph{
		Title:      "Infection Flow — Sample RAT",
		SummaryBar: "JS loader -> PowerShell -> persistence -> process hollowing -> RAT",
		Stages: []FlowStage{
			{ID: "s1", Step: 1, Title: "JS Loader", Icon: "js", Artifacts: []string{"roster.js", "wscript.exe"}, Action: "Execute", Status: "confirmed"},
			{ID: "s2", Step: 2, Title: "Temp PS1", Icon: "decode", Artifacts: []string{`%TEMP%\r.ps1`}, Action: "Decode", Technique: "Base64 + ChaCha20", Status: "confirmed"},
			{ID: "s3", Step: 3, Title: "Persistence", Icon: "task", Artifacts: []string{"Scheduled Task"}, Details: []string{"Action: wscript.exe //B", "Trigger: user logon"}, Status: "confirmed"},
			{ID: "s4", Step: 4, Title: "Hollowing", Icon: "hollow", Artifacts: []string{"MSBuild.exe"}, Details: []string{"CreateProcessW", "WriteProcessMemory"}, Status: "inferred"},
		},
		Edges: []FlowEdge{
			{From: "s1", To: "s2", Status: "confirmed"},
			{From: "s2", To: "s3", Status: "confirmed"},
			{From: "s2", To: "s4", Label: "inferred", Status: "inferred"},
		},
		Capabilities: []FlowCapability{
			{Icon: "c2", Label: "C2 (TCP)"},
			{Icon: "keylog", Label: "Keylogging"},
			{Icon: "theft", Label: "Data Theft"},
		},
	}
	svg := RenderFlowGraphSVG(fg)
	for _, want := range []string{
		`viewBox="0 0 1920 1080"`,
		`#F7F8F8`,
		`#76CEA2`,
		`#36C583`,
		`#E33325`,
		`Infection Flow — Sample RAT`,
		`stroke-dasharray="8 6"`,
		`Keylogging`,
		`process hollowing`,
	} {
		if !strings.Contains(svg, want) {
			t.Fatalf("SVG missing %q", want)
		}
	}
}
