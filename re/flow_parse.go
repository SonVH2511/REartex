package re

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

var canonicalFlowStageKinds = map[string]bool{
	"entry":     true,
	"stage":     true,
	"decision":  true,
	"hook":      true,
	"transform": true,
	"data":      true,
	"real":      true,
	"decoy":     true,
	"sink":      true,
}

var flowStageKindAliases = map[string]string{
	"anti_analysis": "decision",
	"anti-analysis": "decision",
	"antidebug":     "decision",
	"anti_debug":    "decision",
	"anti-debug":    "decision",
	"check":         "decision",
	"gate":          "decision",
	"branch":        "decision",
	"guard":         "decision",
	"predicate":     "decision",
	"crypto":        "transform",
	"decode":        "transform",
	"decrypt":       "transform",
	"unpack":        "transform",
	"decompress":    "transform",
	"obfuscation":   "transform",
	"hash":          "transform",
	"cipher":        "transform",
	"math":          "transform",
	"dispatch":      "stage",
	"dispatcher":    "stage",
	"orchestrator":  "stage",
	"loader":        "stage",
	"init":          "stage",
	"setup":         "stage",
	"runner":        "stage",
	"worker":        "stage",
	"verdict":       "real",
	"flag":          "real",
	"accept":        "real",
	"success":       "real",
	"target":        "real",
	"checker":       "real",
	"validator":     "real",
	"honeypot":      "decoy",
	"dead":          "decoy",
	"fake":          "decoy",
	"trap":          "decoy",
	"dummy":         "decoy",
	"c2":            "sink",
	"exfil":         "sink",
	"network":       "sink",
	"output":        "sink",
	"persist":       "sink",
	"persistence":   "sink",
	"drop":          "sink",
	"state":         "data",
	"table":         "data",
	"buffer":        "data",
	"memory":        "data",
	"config":        "data",
	"artifact":      "data",
}

var canonicalFlowEdgeKinds = map[string]bool{
	"flow":        true,
	"branch_real": true,
	"decoy":       true,
	"hook":        true,
	"data_mutate": true,
	"unpack":      true,
	"ipc":         true,
}

var flowEdgeKindAliases = map[string]string{
	"call":       "flow",
	"next":       "flow",
	"normal":     "flow",
	"seq":        "flow",
	"sequence":   "flow",
	"control":    "flow",
	"branch":     "branch_real",
	"real":       "branch_real",
	"clean":      "branch_real",
	"pass":       "branch_real",
	"valid":      "branch_real",
	"accept":     "branch_real",
	"true":       "branch_real",
	"error":      "decoy",
	"fail":       "decoy",
	"honeypot":   "decoy",
	"dead":       "decoy",
	"fake":       "decoy",
	"false":      "decoy",
	"reject":     "decoy",
	"data":       "data_mutate",
	"mutate":     "data_mutate",
	"state":      "data_mutate",
	"write":      "data_mutate",
	"transform":  "data_mutate",
	"decrypt":    "unpack",
	"extract":    "unpack",
	"decompress": "unpack",
	"thread":     "ipc",
	"iocp":       "ipc",
	"rpc":        "ipc",
	"pipe":       "ipc",
	"syscall":    "ipc",
}

var knownFlowTopKeys = map[string]bool{
	"task_id":      true,
	"title":        true,
	"layout":       true,
	"source_note":  true,
	"summary_bar":  true,
	"stages":       true,
	"edges":        true,
	"capabilities": true,
	"updated_at":   true,
}

var knownFlowStageKeys = map[string]bool{
	"id":            true,
	"step":          true,
	"title":         true,
	"kind":          true,
	"phase":         true,
	"zone":          true,
	"icon":          true,
	"artifacts":     true,
	"artifact_id":   true,
	"va":            true,
	"symbol_name":   true,
	"action":        true,
	"technique":     true,
	"details":       true,
	"substeps":      true,
	"status":        true,
	"evidence_refs": true,
	"row":           true,
}

var knownFlowEdgeKeys = map[string]bool{
	"from":          true,
	"to":            true,
	"label":         true,
	"kind":          true,
	"status":        true,
	"evidence_refs": true,
}

// ParseAndNormalizeFlowGraphJSON decodes a FlowGraph JSON document while
// preventing silent drops of common field aliases (e.g. stage "summary" ->
// "details", stage "label" -> "title", numeric "va" -> "0x..." string) and
// normalizing non-canonical stage/edge kinds with explicit, actionable warnings.
func ParseAndNormalizeFlowGraphJSON(raw []byte) (FlowGraph, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return FlowGraph{}, nil, fmt.Errorf("bad json: %w", err)
	}
	if top == nil {
		return FlowGraph{}, nil, fmt.Errorf("bad json: expected JSON object")
	}

	var fg FlowGraph
	var warnings []string

	if v, ok := top["task_id"]; ok {
		if n, ok := decodeJSONInt64(v); ok {
			fg.TaskID = n
		}
	}
	fg.Title = decodeJSONString(top["title"])
	fg.Layout = decodeJSONString(top["layout"])
	fg.SourceNote = decodeJSONString(top["source_note"])
	fg.SummaryBar = decodeJSONString(top["summary_bar"])
	if fg.SummaryBar == "" {
		if s := decodeJSONString(top["summary"]); s != "" {
			fg.SummaryBar = s
			warnings = append(warnings, `flow: mapped alias "summary" -> "summary_bar" (canonical field is "summary_bar")`)
		}
	}
	if v, ok := top["updated_at"]; ok && len(bytes.TrimSpace(v)) > 0 && string(bytes.TrimSpace(v)) != "null" {
		var ts time.Time
		if err := json.Unmarshal(v, &ts); err == nil {
			fg.UpdatedAt = ts
		}
	}

	var unknownTop []string
	for k := range top {
		if knownFlowTopKeys[k] || k == "summary" {
			continue
		}
		unknownTop = append(unknownTop, k)
	}
	if len(unknownTop) > 0 {
		sort.Strings(unknownTop)
		warnings = append(warnings, fmt.Sprintf("flow: ignored unknown top-level field(s) %v (canonical: title, layout, summary_bar, source_note, stages, edges, capabilities)", unknownTop))
	}

	if rawStages, ok := top["stages"]; ok && len(bytes.TrimSpace(rawStages)) > 0 && string(bytes.TrimSpace(rawStages)) != "null" {
		stages, stWarn, err := parseFlowStagesJSON(rawStages)
		if err != nil {
			return FlowGraph{}, warnings, err
		}
		fg.Stages = stages
		warnings = append(warnings, stWarn...)
	}

	if rawEdges, ok := top["edges"]; ok && len(bytes.TrimSpace(rawEdges)) > 0 && string(bytes.TrimSpace(rawEdges)) != "null" {
		edges, edWarn, err := parseFlowEdgesJSON(rawEdges)
		if err != nil {
			return FlowGraph{}, warnings, err
		}
		fg.Edges = edges
		warnings = append(warnings, edWarn...)
	}

	if rawCaps, ok := top["capabilities"]; ok && len(bytes.TrimSpace(rawCaps)) > 0 && string(bytes.TrimSpace(rawCaps)) != "null" {
		var caps []FlowCapability
		if err := json.Unmarshal(rawCaps, &caps); err != nil {
			return FlowGraph{}, warnings, fmt.Errorf("bad capabilities json: %w", err)
		}
		fg.Capabilities = caps
	}

	return fg, warnings, nil
}

// ParseFlowStagesJSON parses and normalizes a standalone JSON array of stages
// (used by both HTTP PUT /re/flow and the internal re_set_flow_graph tool).
func ParseFlowStagesJSON(raw []byte) ([]FlowStage, []string, error) {
	return parseFlowStagesJSON(raw)
}

// ParseFlowEdgesJSON parses and normalizes a standalone JSON array of edges
// (used by both HTTP PUT /re/flow and the internal re_set_flow_graph tool).
func ParseFlowEdgesJSON(raw []byte) ([]FlowEdge, []string, error) {
	return parseFlowEdgesJSON(raw)
}

func parseFlowStagesJSON(raw []byte) ([]FlowStage, []string, error) {
	var rawList []map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&rawList); err != nil {
		return nil, nil, fmt.Errorf("bad stages json: %w", err)
	}

	stages := make([]FlowStage, 0, len(rawList))
	var warnings []string

	for i, obj := range rawList {
		if obj == nil {
			return nil, warnings, fmt.Errorf("stage[%d]: expected JSON object", i)
		}
		var st FlowStage
		st.ID = strings.TrimSpace(decodeJSONString(obj["id"]))
		stageTag := st.ID
		if stageTag == "" {
			stageTag = fmt.Sprintf("stage[%d]", i)
		}

		if n, ok := decodeJSONInt(obj["step"]); ok {
			st.Step = n
		}
		if n, ok := decodeJSONInt(obj["row"]); ok {
			st.Row = n
		}
		if n, ok := decodeJSONInt64(obj["artifact_id"]); ok {
			st.ArtifactID = n
		}
		st.Title = strings.TrimSpace(decodeJSONString(obj["title"]))
		if st.Title == "" {
			for _, alias := range []string{"label", "name"} {
				if v := strings.TrimSpace(decodeJSONString(obj[alias])); v != "" {
					st.Title = v
					warnings = append(warnings, fmt.Sprintf("stage %q: mapped alias %q -> \"title\" (canonical field is \"title\")", stageTag, alias))
					break
				}
			}
		}
		if st.Title == "" {
			return nil, warnings, fmt.Errorf("stage[%d] (%s): title is required", i, stageTag)
		}

		st.Kind = strings.TrimSpace(decodeJSONString(obj["kind"]))
		if st.Kind != "" {
			normKind, warn := normalizeFlowStageKind(stageTag, st.Kind)
			st.Kind = normKind
			if warn != "" {
				warnings = append(warnings, warn)
			}
		}

		st.Phase = strings.TrimSpace(decodeJSONString(obj["phase"]))
		st.Zone = strings.TrimSpace(decodeJSONString(obj["zone"]))
		st.Icon = strings.TrimSpace(decodeJSONString(obj["icon"]))
		st.SymbolName = strings.TrimSpace(decodeJSONString(obj["symbol_name"]))
		st.Action = strings.TrimSpace(decodeJSONString(obj["action"]))
		st.Technique = strings.TrimSpace(decodeJSONString(obj["technique"]))
		st.Status = strings.TrimSpace(decodeJSONString(obj["status"]))

		if rawVA, hasVA := obj["va"]; hasVA && len(bytes.TrimSpace(rawVA)) > 0 && string(bytes.TrimSpace(rawVA)) != "null" {
			vaStr, err := decodeFlexVAString(rawVA)
			if err != nil {
				return nil, warnings, fmt.Errorf("stage %q: invalid va: %w", stageTag, err)
			}
			st.VA = vaStr
		}

		if rawArts, ok := obj["artifacts"]; ok && len(bytes.TrimSpace(rawArts)) > 0 && string(bytes.TrimSpace(rawArts)) != "null" {
			st.Artifacts = decodeStringOrSlice(rawArts)
		}
		if rawRefs, ok := obj["evidence_refs"]; ok && len(bytes.TrimSpace(rawRefs)) > 0 && string(bytes.TrimSpace(rawRefs)) != "null" {
			st.EvidenceRefs = decodeStringOrSlice(rawRefs)
		}
		if rawSub, ok := obj["substeps"]; ok && len(bytes.TrimSpace(rawSub)) > 0 && string(bytes.TrimSpace(rawSub)) != "null" {
			st.Substeps = decodeStringOrSlice(rawSub)
		}
		if rawDet, ok := obj["details"]; ok && len(bytes.TrimSpace(rawDet)) > 0 && string(bytes.TrimSpace(rawDet)) != "null" {
			trimmed := bytes.TrimSpace(rawDet)
			if len(trimmed) > 0 && trimmed[0] == '"' {
				s := decodeJSONString(rawDet)
				if s != "" {
					st.Details = splitSummaryToDetails(s)
					warnings = append(warnings, fmt.Sprintf("stage %q: coerced string \"details\" into []string", stageTag))
				}
			} else {
				var list []string
				if err := json.Unmarshal(rawDet, &list); err != nil {
					return nil, warnings, fmt.Errorf("stage %q: invalid details (expected []string): %w", stageTag, err)
				}
				for _, item := range list {
					if c := strings.TrimSpace(item); c != "" {
						st.Details = append(st.Details, c)
					}
				}
			}
		}

		// Preserve prose aliases ("summary", "description", "subtitle") into Details
		// instead of silently dropping them, while warning the caller of canonical fields.
		for _, alias := range []string{"summary", "description", "subtitle"} {
			if rawVal, exists := obj[alias]; exists {
				if txt := strings.TrimSpace(decodeJSONString(rawVal)); txt != "" {
					chunks := splitSummaryToDetails(txt)
					if len(st.Details) == 0 {
						st.Details = append(st.Details, chunks...)
					} else if st.Action == "" {
						st.Action = chunks[0]
					}
					warnings = append(warnings, fmt.Sprintf("stage %q: mapped alias %q -> \"details\" (canonical stage fields: step, phase, title, kind, action, technique, details[], va, symbol_name, evidence_refs)", stageTag, alias))
				}
			}
		}

		var unknownKeys []string
		for k := range obj {
			if knownFlowStageKeys[k] || k == "label" || k == "name" || k == "summary" || k == "description" || k == "subtitle" {
				continue
			}
			unknownKeys = append(unknownKeys, k)
		}
		if len(unknownKeys) > 0 {
			sort.Strings(unknownKeys)
			warnings = append(warnings, fmt.Sprintf("stage %q: ignored unknown field(s) %v (canonical: id, step, title, kind, phase, icon, artifacts, artifact_id, va, symbol_name, action, technique, details, status, evidence_refs, row)", stageTag, unknownKeys))
		}

		stages = append(stages, st)
	}
	return stages, warnings, nil
}

func parseFlowEdgesJSON(raw []byte) ([]FlowEdge, []string, error) {
	var rawList []map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&rawList); err != nil {
		return nil, nil, fmt.Errorf("bad edges json: %w", err)
	}

	edges := make([]FlowEdge, 0, len(rawList))
	var warnings []string

	for i, obj := range rawList {
		if obj == nil {
			return nil, warnings, fmt.Errorf("edge[%d]: expected JSON object", i)
		}
		var ed FlowEdge
		ed.From = strings.TrimSpace(decodeJSONString(obj["from"]))
		ed.To = strings.TrimSpace(decodeJSONString(obj["to"]))
		edgeTag := fmt.Sprintf("%s->%s", ed.From, ed.To)
		ed.Label = strings.TrimSpace(decodeJSONString(obj["label"]))
		if ed.Label == "" {
			for _, alias := range []string{"summary", "description", "title"} {
				if v := strings.TrimSpace(decodeJSONString(obj[alias])); v != "" {
					ed.Label = v
					warnings = append(warnings, fmt.Sprintf("edge %s: mapped alias %q -> \"label\" (canonical field is \"label\")", edgeTag, alias))
					break
				}
			}
		}
		ed.Kind = strings.TrimSpace(decodeJSONString(obj["kind"]))
		if ed.Kind != "" {
			normKind, warn := normalizeFlowEdgeKind(edgeTag, ed.Kind)
			ed.Kind = normKind
			if warn != "" {
				warnings = append(warnings, warn)
			}
		}
		ed.Status = strings.TrimSpace(decodeJSONString(obj["status"]))
		if rawRefs, ok := obj["evidence_refs"]; ok && len(bytes.TrimSpace(rawRefs)) > 0 && string(bytes.TrimSpace(rawRefs)) != "null" {
			ed.EvidenceRefs = decodeStringOrSlice(rawRefs)
		}

		var unknownKeys []string
		for k := range obj {
			if knownFlowEdgeKeys[k] || k == "summary" || k == "description" || k == "title" {
				continue
			}
			unknownKeys = append(unknownKeys, k)
		}
		if len(unknownKeys) > 0 {
			sort.Strings(unknownKeys)
			warnings = append(warnings, fmt.Sprintf("edge %s: ignored unknown field(s) %v (canonical: from, to, label, kind, status, evidence_refs)", edgeTag, unknownKeys))
		}
		edges = append(edges, ed)
	}
	return edges, warnings, nil
}

func normalizeFlowStageKind(stageTag, raw string) (string, string) {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || canonicalFlowStageKinds[low] {
		return low, ""
	}
	if mapped, ok := flowStageKindAliases[low]; ok {
		return mapped, fmt.Sprintf("stage %q: normalized non-canonical kind %q -> %q (canonical: entry|stage|decision|hook|transform|data|real|decoy|sink)", stageTag, raw, mapped)
	}
	return low, fmt.Sprintf("stage %q: non-canonical kind %q (canonical: entry|stage|decision|hook|transform|data|real|decoy|sink)", stageTag, raw)
}

func normalizeFlowEdgeKind(edgeTag, raw string) (string, string) {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || canonicalFlowEdgeKinds[low] {
		return low, ""
	}
	if mapped, ok := flowEdgeKindAliases[low]; ok {
		return mapped, fmt.Sprintf("edge %s: normalized non-canonical kind %q -> %q (canonical: flow|branch_real|decoy|hook|data_mutate|unpack|ipc)", edgeTag, raw, mapped)
	}
	return low, fmt.Sprintf("edge %s: non-canonical kind %q (canonical: flow|branch_real|decoy|hook|data_mutate|unpack|ipc)", edgeTag, raw)
}

func splitSummaryToDetails(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	// First split on explicit newlines or semicolons, then sentence breaks if still a single long block.
	var parts []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, seg := range strings.Split(line, "; ") {
			if c := strings.TrimSpace(seg); c != "" {
				parts = append(parts, c)
			}
		}
	}
	if len(parts) == 1 && len(parts[0]) > 110 {
		sent := strings.Split(parts[0], ". ")
		if len(sent) > 1 {
			parts = parts[:0]
			for _, seg := range sent {
				if c := strings.TrimSpace(strings.TrimSuffix(seg, ".")); c != "" {
					parts = append(parts, c)
				}
			}
		}
	}
	if len(parts) > 4 {
		rest := strings.Join(parts[3:], "; ")
		parts = append(parts[:3], rest)
	}
	return parts
}

func decodeFlexVAString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return "", nil
		}
		if _, v, err := ParseAddressString(s); err == nil {
			if strings.HasPrefix(strings.ToLower(s), "0x") {
				return s, nil
			}
			return fmt.Sprintf("0x%x", v), nil
		}
		return s, nil
	}
	u, err := strconv.ParseUint(string(trimmed), 10, 64)
	if err != nil {
		return "", fmt.Errorf("expected hex string or uint64, got %s", string(trimmed))
	}
	return fmt.Sprintf("0x%x", u), nil
}

func decodeJSONString(raw json.RawMessage) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return ""
}

func decodeJSONInt(raw json.RawMessage) (int, bool) {
	if n, ok := decodeJSONInt64(raw); ok {
		return int(n), true
	}
	return 0, false
}

func decodeJSONInt64(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return 0, false
	}
	if n, err := strconv.ParseInt(string(trimmed), 10, 64); err == nil {
		return n, true
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func decodeStringOrSlice(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil && strings.TrimSpace(s) != "" {
			return []string{strings.TrimSpace(s)}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err == nil {
		out := make([]string, 0, len(list))
		for _, item := range list {
			if c := strings.TrimSpace(item); c != "" {
				out = append(out, c)
			}
		}
		return out
	}
	return nil
}
