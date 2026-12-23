package agent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

const (
	reMathModelSummaryMax  = 1200
	reMilestoneSummaryMax  = 600
	reDeadEndSummaryMax    = 600
	reEvidenceSummaryMax   = 400
	rePinnedMathModelsCap  = 8
	rePinnedMilestonesCap  = 12
	rePinnedDeadEndsCap    = 12
	reFlowStagesCap        = 32
	reFlowEdgesCap         = 48
	reArtifactsOverviewCap = 24
	reStructuredFieldLimit = 3000
	reScopeFieldLimit      = 1500
)

// IsCompressedArchiveArtifact detects compressed container archives (.rar, .zip,
// .7z, .tar, .gz, .bz2, .xz, .cab, or matching file magic bytes) while excluding
// zip-backed executable/document formats (.apk, .jar, .ipa, .docx, .xlsx, .pptx)
// that static providers like jadx intentionally inspect directly.
func IsCompressedArchiveArtifact(filename, format, blobPath string) (bool, string) {
	lowName := strings.ToLower(strings.TrimSpace(filename))
	for _, nonArchiveZip := range []string{".apk", ".jar", ".aar", ".war", ".ear", ".ipa", ".xpi", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"} {
		if strings.HasSuffix(lowName, nonArchiveZip) {
			return false, ""
		}
	}
	for _, suffix := range []struct {
		ext  string
		kind string
	}{
		{".tar.gz", "tar.gz"},
		{".tar.bz2", "tar.bz2"},
		{".tar.xz", "tar.xz"},
		{".tgz", "tgz"},
		{".rar", "rar"},
		{".zip", "zip"},
		{".7z", "7z"},
		{".tar", "tar"},
		{".gz", "gzip"},
		{".bz2", "bzip2"},
		{".xz", "xz"},
		{".cab", "cab"},
	} {
		if strings.HasSuffix(lowName, suffix.ext) {
			return true, suffix.kind
		}
	}
	lowFmt := strings.ToLower(strings.TrimSpace(format))
	switch lowFmt {
	case "rar", "zip", "7z", "archive", "gzip", "tar", "bzip2", "xz", "cab":
		return true, lowFmt
	}
	if blobPath != "" {
		f, err := os.Open(blobPath)
		if err == nil {
			defer f.Close()
			var hdr [8]byte
			n, _ := f.Read(hdr[:])
			b := hdr[:n]
			switch {
			case len(b) >= 7 && bytes.HasPrefix(b, []byte{'R', 'a', 'r', '!', 0x1a, 0x07}):
				return true, "rar"
			case len(b) >= 6 && bytes.HasPrefix(b, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}):
				return true, "7z"
			case len(b) >= 4 && bytes.HasPrefix(b, []byte{'P', 'K', 0x03, 0x04}):
				return true, "zip"
			case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
				return true, "gzip"
			case len(b) >= 3 && bytes.HasPrefix(b, []byte{'B', 'Z', 'h'}):
				return true, "bzip2"
			case len(b) >= 6 && bytes.HasPrefix(b, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
				return true, "xz"
			}
		}
	}
	return false, ""
}

// IsBinaryDisassemblerProvider reports providers that expect native/managed
// executable or bytecode images and must never be invoked directly on compressed
// archive containers like .rar/.zip/.7z (die is allowed for container triage).
func IsBinaryDisassemblerProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "ida", "llvm-objdump", "objdump", "ghidra", "rizin", "upx", "dnspy", "jadx", "kuna":
		return true
	default:
		return false
	}
}

func runeCap(s string, maxRunes int) (string, bool) {
	if maxRunes <= 0 {
		return s, false
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s, false
	}
	return string(r[:maxRunes]) + "…", true
}

func compactJSONField(v any, maxBytes int) (any, bool) {
	if v == nil {
		return nil, false
	}
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || string(raw) == "null" {
		return nil, false
	}
	if len(raw) <= maxBytes {
		return v, false
	}
	return map[string]any{
		"_truncated": true,
		"bytes":      len(raw),
		"hint":       "call node_detail(id) for full JSON",
	}, true
}

// buildREOverviewBlocks computes compact, high-signal RE handoff context for
// internal planners and workers so they see the same verified Execution Flow,
// artifact inventory (with archive flags + symbol/annotation counts), and
// un-truncated math_model / dead_end records that external brains read from
// /brain/handoff — preventing context amnesia on Resume.
func buildREOverviewBlocks(t *ToolSet, factNodes []*db.Node, factFrom map[int64]int64) map[string]any {
	blocks := map[string]any{}

	// 1. Pinned math_model, milestone (refutations & stage milestones, preserving each
	// item's verification tier/source/scope without elevating unverified items), and
	// dead_end facts (full structured bounds & longer summaries, avoiding the 160-rune
	// truncation applied to flat recent_facts).
	mathModels := make([]map[string]any, 0, rePinnedMathModelsCap)
	milestones := make([]map[string]any, 0, rePinnedMilestonesCap)
	deadEnds := make([]map[string]any, 0, rePinnedDeadEndsCap)
	for _, n := range factNodes {
		if n == nil {
			continue
		}
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) != nil {
			continue
		}
		fc := re.ClassifyFactPayload(n.Payload)
		attachEvidenceMeta := func(entry map[string]any) {
			if fc.Source != "" {
				entry["source"] = fc.Source
			}
			if fc.Evidence != "" {
				ev, evTrunc := runeCap(fc.Evidence, reEvidenceSummaryMax)
				entry["evidence"] = ev
				if evTrunc {
					entry["evidence_truncated"] = true
				}
			}
			if fc.ProvenanceNote != "" {
				entry["provenance_note"] = fc.ProvenanceNote
			}
		}
		switch fc.FactType {
		case "math_model":
			if len(mathModels) >= rePinnedMathModelsCap {
				continue
			}
			summ, trunc := runeCap(fc.Summary, reMathModelSummaryMax)
			entry := map[string]any{
				"id":               n.ID,
				"summary":          summ,
				"tier":             fc.Tier,
				"confidence":       fc.Confidence,
				"provenance":       fc.Provenance,
				"execution_origin": fc.ExecutionOrigin,
			}
			attachEvidenceMeta(entry)
			if trunc {
				entry["summary_truncated"] = true
			}
			if from := factFrom[n.ID]; from > 0 {
				entry["from_intent"] = from
			}
			if fc.ProvenanceActivityID > 0 {
				entry["provenance_activity_id"] = fc.ProvenanceActivityID
			}
			if mr, ok := fp["model_ref"].(string); ok && strings.TrimSpace(mr) != "" {
				entry["model_ref"] = strings.TrimSpace(mr)
			}
			if st, ok := fp["structured"]; ok && st != nil {
				if val, _ := compactJSONField(st, reStructuredFieldLimit); val != nil {
					entry["structured"] = val
				}
			}
			if sc, ok := fp["scope"]; ok && sc != nil {
				if val, _ := compactJSONField(sc, reScopeFieldLimit); val != nil {
					entry["scope"] = val
				}
			}
			mathModels = append(mathModels, entry)
		case "milestone":
			if len(milestones) >= rePinnedMilestonesCap {
				continue
			}
			summ, trunc := runeCap(fc.Summary, reMilestoneSummaryMax)
			entry := map[string]any{
				"id":               n.ID,
				"summary":          summ,
				"tier":             fc.Tier,
				"confidence":       fc.Confidence,
				"provenance":       fc.Provenance,
				"execution_origin": fc.ExecutionOrigin,
			}
			attachEvidenceMeta(entry)
			if trunc {
				entry["summary_truncated"] = true
			}
			if from := factFrom[n.ID]; from > 0 {
				entry["from_intent"] = from
			}
			if fc.ProvenanceActivityID > 0 {
				entry["provenance_activity_id"] = fc.ProvenanceActivityID
			}
			if sc, ok := fp["scope"]; ok && sc != nil {
				if val, _ := compactJSONField(sc, reScopeFieldLimit); val != nil {
					entry["scope"] = val
				}
			}
			if st, ok := fp["structured"]; ok && st != nil {
				if val, _ := compactJSONField(st, reStructuredFieldLimit); val != nil {
					entry["structured"] = val
				}
			}
			milestones = append(milestones, entry)
		case "dead_end":
			if len(deadEnds) >= rePinnedDeadEndsCap {
				continue
			}
			summ, trunc := runeCap(fc.Summary, reDeadEndSummaryMax)
			entry := map[string]any{
				"id":               n.ID,
				"summary":          summ,
				"tier":             fc.Tier,
				"confidence":       fc.Confidence,
				"provenance":       fc.Provenance,
				"execution_origin": fc.ExecutionOrigin,
			}
			attachEvidenceMeta(entry)
			if trunc {
				entry["summary_truncated"] = true
			}
			if from := factFrom[n.ID]; from > 0 {
				entry["from_intent"] = from
			}
			if fc.ProvenanceActivityID > 0 {
				entry["provenance_activity_id"] = fc.ProvenanceActivityID
			}
			if sc, ok := fp["scope"]; ok && sc != nil {
				if val, _ := compactJSONField(sc, reScopeFieldLimit); val != nil {
					entry["scope"] = val
				}
			}
			deadEnds = append(deadEnds, entry)
		}
	}
	if len(mathModels) > 0 {
		blocks["re_math_models"] = mathModels
	}
	if len(milestones) > 0 {
		blocks["re_milestones"] = milestones
	}
	if len(deadEnds) > 0 {
		blocks["re_dead_ends"] = deadEnds
	}

	if t == nil || t.reDB == nil || t.taskID <= 0 {
		return blocks
	}

	// 2. Authorized RE artifacts + lightweight symbol/annotation/provider counts + archive flags.
	if arts, err := t.reDB.ListTaskArtifacts(t.taskID); err == nil && len(arts) > 0 {
		stats, _ := t.reDB.SummarizeTaskArtifactStats(t.taskID)
		capN := len(arts)
		if capN > reArtifactsOverviewCap {
			capN = reArtifactsOverviewCap
		}
		artList := make([]map[string]any, 0, capN)
		for _, a := range arts[:capN] {
			blobPath := ""
			if t.reBlobs != nil {
				blobPath, _ = t.reBlobs.BlobPath(a.SHA256)
			}
			isArchive, archKind := IsCompressedArchiveArtifact(a.Filename, a.Format, blobPath)
			st := stats[a.ID]
			row := map[string]any{
				"artifact_id":      a.ID,
				"filename":         filepath.Base(a.Filename),
				"format":           a.Format,
				"arch":             a.Arch,
				"bits":             a.Bits,
				"size":             a.Size,
				"role":             a.Role,
				"symbol_count":     st.SymbolCount,
				"annotation_count": st.AnnotationCount,
			}
			if a.ParentArtifact != nil && *a.ParentArtifact > 0 {
				row["parent_artifact_id"] = *a.ParentArtifact
			}
			if len(st.Providers) > 0 {
				row["analysis_providers"] = st.Providers
			}
			if isArchive {
				row["is_archive"] = true
				row["archive_kind"] = archKind
			}
			artList = append(artList, row)
		}
		blocks["re_artifacts"] = artList
	}

	// 3. Compact Execution / Infection Flow Graph (SVG-free) so planner & worker
	// immediately know verified stages, real vs decoy branches, and key symbols/VAs.
	if fg, _, err := t.reDB.GetREFlowGraph(t.taskID); err == nil && fg != nil && (len(fg.Stages) > 0 || strings.TrimSpace(fg.Title) != "") {
		prov, _ := t.reDB.ResolveREFlowProvenance(t.taskID, fg)
		stagesCap := len(fg.Stages)
		if stagesCap > reFlowStagesCap {
			stagesCap = reFlowStagesCap
		}
		stages := make([]map[string]any, 0, stagesCap)
		for _, s := range fg.Stages[:stagesCap] {
			sm := map[string]any{
				"id":    s.ID,
				"title": s.Title,
			}
			if s.Step > 0 {
				sm["step"] = s.Step
			}
			if s.Kind != "" {
				sm["kind"] = s.Kind
			}
			if s.Phase != "" {
				sm["phase"] = s.Phase
			}
			if s.Status != "" {
				sm["status"] = s.Status
			}
			if s.ArtifactID > 0 {
				sm["artifact_id"] = s.ArtifactID
			}
			if s.VA != "" {
				sm["va"] = s.VA
			}
			if s.SymbolName != "" {
				sm["symbol_name"] = s.SymbolName
			}
			if s.Action != "" {
				sm["action"], _ = runeCap(s.Action, 140)
			}
			stages = append(stages, sm)
		}
		edgesCap := len(fg.Edges)
		if edgesCap > reFlowEdgesCap {
			edgesCap = reFlowEdgesCap
		}
		edges := make([]map[string]any, 0, edgesCap)
		for _, e := range fg.Edges[:edgesCap] {
			em := map[string]any{
				"from": e.From,
				"to":   e.To,
			}
			if e.Kind != "" {
				em["kind"] = e.Kind
			}
			if e.Status != "" {
				em["status"] = e.Status
			}
			if e.Label != "" {
				em["label"], _ = runeCap(e.Label, 120)
			}
			edges = append(edges, em)
		}
		fgMap := map[string]any{
			"title":       fg.Title,
			"stage_count": len(fg.Stages),
			"edge_count":  len(fg.Edges),
			"stages":      stages,
			"edges":       edges,
		}
		if fg.SummaryBar != "" {
			fgMap["summary_bar"] = fg.SummaryBar
		}
		if prov != nil {
			fgMap["confirmed_stages_backed"] = prov.BackedConfirmedStages
			fgMap["confirmed_stages_total"] = prov.TotalConfirmedStages
		}
		blocks["re_flow_graph"] = fgMap
	}

	return blocks
}

// hasPriorREProgress reports whether an RE graph_overview snapshot already
// contains substantive prior analysis (facts beyond the single origin fact,
// findings, finished intents, an Execution Flow Graph, pinned models/dead ends,
// or indexed symbols/annotations on any artifact). Used to separate Resume /
// Continuation planner framing from fresh-target triage.
func hasPriorREProgress(overview map[string]any) bool {
	if overview == nil {
		return false
	}
	if n, ok := overview["findings_total"].(int); ok && n > 0 {
		return true
	}
	if n, ok := overview["facts"].(int); ok && n > 1 {
		return true
	}
	if n, ok := overview["done_intents_total"].(int); ok && n > 0 {
		return true
	}
	if _, ok := overview["re_flow_graph"]; ok {
		return true
	}
	if mm, ok := overview["re_math_models"].([]map[string]any); ok && len(mm) > 0 {
		return true
	}
	if ms, ok := overview["re_milestones"].([]map[string]any); ok && len(ms) > 0 {
		return true
	}
	if de, ok := overview["re_dead_ends"].([]map[string]any); ok && len(de) > 0 {
		return true
	}
	if arts, ok := overview["re_artifacts"].([]map[string]any); ok {
		for _, a := range arts {
			if sc, ok := a["symbol_count"].(int); ok && sc > 0 {
				return true
			}
			if ac, ok := a["annotation_count"].(int); ok && ac > 0 {
				return true
			}
			if provs, ok := a["analysis_providers"].([]string); ok && len(provs) > 0 {
				return true
			}
		}
	}
	return false
}
