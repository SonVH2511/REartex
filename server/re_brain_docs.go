package server

import (
	"encoding/json"
	"net/http"
	"strings"
)

// canonicalFlowExampleJSON is the single self-contained Execution Flow example
// published in /api/brain/docs, /api/openapi.json, and mirrored verbatim in
// skills/re-artex-api/SKILL.md. Every edge references a declared stage ID and
// every stage/edge uses canonical kinds, details[], and evidence_refs so
// replacing only task-scoped IDs (e.g. fact:10) succeeds with ?strict=1 and
// zero warnings.
const canonicalFlowExampleJSON = `{
  "title": "Execution Flow — sample.exe",
  "summary_bar": "Entry Parser -> Verify Gate (real branch)",
  "layout": "two_row_zigzag",
  "stages": [
    {
      "id": "entry_parse",
      "step": 1,
      "phase": "Phase 1: Entry",
      "title": "Entry & Input Parser",
      "kind": "entry",
      "va": "0x140001000",
      "symbol_name": "main",
      "action": "Parse 64-hex input",
      "technique": "Option<[u8; 32]>",
      "details": [
        "Reads stdin and rejects length != 64",
        "Passes decoded 32-byte buffer to verify_gate"
      ],
      "status": "confirmed",
      "evidence_refs": ["fact:10"]
    },
    {
      "id": "verify_gate",
      "step": 2,
      "phase": "Phase 2: Check",
      "title": "Clean Path Verify Gate",
      "kind": "decision",
      "va": "0x140001200",
      "symbol_name": "verify_gate",
      "action": "Check input predicate",
      "technique": "Static constraint check",
      "details": [
        "Evaluates clean-execution checker predicate",
        "Returns AL=1 only when all rounds match"
      ],
      "status": "confirmed",
      "evidence_refs": ["fact:10"]
    }
  ],
  "edges": [
    {
      "from": "entry_parse",
      "to": "verify_gate",
      "label": "valid 64-hex -> [u8; 32]",
      "kind": "branch_real",
      "status": "confirmed",
      "evidence_refs": ["fact:10"]
    }
  ]
}`

type brainAPIEndpointDoc struct {
	Group          string            `json:"group"`
	Method         string            `json:"method"`
	Path           string            `json:"path"`
	Summary        string            `json:"summary"`
	QueryParams    []string          `json:"query_params,omitempty"`
	RequestSchema  map[string]any    `json:"request_schema,omitempty"`
	RequestExample map[string]any    `json:"request_example,omitempty"`
	ResponseStatus string            `json:"response_status,omitempty"`
	ResponseMIME   string            `json:"response_mime,omitempty"`
	ResponseSchema map[string]any    `json:"response_schema,omitempty"`
	ExtraResponses map[string]string `json:"extra_responses,omitempty"`
	Notes          string            `json:"notes,omitempty"`
}

func oaStr(desc string, example ...string) map[string]any {
	m := map[string]any{"type": "string", "description": desc}
	if len(example) > 0 {
		m["example"] = example[0]
	}
	return m
}

func oaEnum(desc string, values []string, example string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values, "example": example}
}

func oaInt(desc string, example ...int64) map[string]any {
	m := map[string]any{"type": "integer", "format": "int64", "description": desc}
	if len(example) > 0 {
		m["example"] = example[0]
	}
	return m
}

func oaBool(desc string, example ...bool) map[string]any {
	m := map[string]any{"type": "boolean", "description": desc}
	if len(example) > 0 {
		m["example"] = example[0]
	}
	return m
}

func oaFlexAddr(desc string, example string) map[string]any {
	return map[string]any{
		"oneOf": []map[string]any{
			{"type": "string"},
			{"type": "integer", "format": "uint64"},
		},
		"description": desc,
		"example":     example,
	}
}

func oaObj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func oaArr(items map[string]any, desc string) map[string]any {
	m := map[string]any{"type": "array", "items": items}
	if desc != "" {
		m["description"] = desc
	}
	return m
}

func flowExampleMap() map[string]any {
	var out map[string]any
	_ = json.Unmarshal([]byte(canonicalFlowExampleJSON), &out)
	return out
}

func brainAPICatalog() []brainAPIEndpointDoc {
	reportVersion := oaStr("Original bundle_hash. Required for normal updates unless expected_content_hash is supplied.")
	reportContent := oaStr("Original content_hash, supported for older clients.")
	reportConflict := map[string]string{"409": "Report version or reviewed assets changed. Keep edits and reconcile."}
	imageConflict := map[string]string{"409": "poc_version_conflict. Reload the current image and review it before retrying."}
	reportResponse := oaObj(map[string]any{"client_report": map[string]any{"type": "object"}}, "client_report")
	activityObjSchema := oaObj(map[string]any{
		"id":          oaInt("Activity ID", 2108),
		"node_id":     oaInt("Optional linked intent node ID", 275),
		"worker":      oaStr("Worker label", "external-brain"),
		"kind":        oaStr("Activity kind (tool_result|text|round|result)", "tool_result"),
		"tool":        oaStr("Tool name", "re_python_solve"),
		"tool_use_id": oaStr("Server-issued tool_use_id for backend executions", "pysolve_1"),
		"is_error":    oaBool("True if execution failed or timed out", false),
		"summary":     oaStr("Short activity summary", "bytes=16"),
		"metadata":    map[string]any{"type": "object", "description": "Includes execution_origin (backend_executed|external_reported)"},
		"created_at":  oaStr("RFC3339 timestamp"),
	}, "id", "kind", "summary")

	factItemSchema := oaObj(map[string]any{
		"id":                     oaInt("Fact node ID", 277),
		"state":                  oaStr("Node state", "confirmed"),
		"fact_type":              oaEnum("Fact category", []string{"origin", "observation", "math_model", "dead_end", "hypothesis", "milestone"}, "math_model"),
		"tier":                   oaStr("Provenance tier (verified_observation|external_reported|inference_or_unverified)", "verified_observation"),
		"confidence":             oaEnum("Confidence", []string{"observed", "derived", "inferred"}, "observed"),
		"source":                 oaEnum("Source", []string{"tool_output", "operator_input", "inference", "target_response"}, "tool_output"),
		"provenance":             oaStr("Server-verified provenance label", "verified_activity"),
		"execution_origin":       oaStr("backend_executed | external_reported | operator", "backend_executed"),
		"provenance_activity_id": oaInt("Linked backend tool_result activity ID", 2108),
		"summary":                oaStr("Fact summary"),
		"detail":                 oaStr("Optional extended detail"),
		"evidence":               oaStr("Optional verbatim tool evidence"),
		"structured":             map[string]any{"type": "object", "description": "Machine-readable math_model JSON"},
		"scope":                  map[string]any{"type": "object", "description": "Machine-readable dead_end tested bounds JSON"},
		"model_ref":              oaStr("Optional versioned model identifier", "model_v1"),
	}, "id", "fact_type", "tier", "summary")

	flowStageSchema := oaObj(map[string]any{
		"id":            oaStr("Unique stage ID", "entry_parse"),
		"step":          oaInt("Circular badge step (1..N for main path; 0 for side/decoy branches)", 1),
		"phase":         oaStr("Optional logical phase header", "Phase 1: Entry"),
		"title":         oaStr("Required concise card title", "Entry & Input Parser"),
		"kind":          oaEnum("Canonical visual stage kind", []string{"entry", "stage", "decision", "hook", "transform", "data", "real", "decoy", "sink"}, "entry"),
		"artifact_id":   oaInt("Optional artifact ID for click-to-code jump", 43),
		"va":            oaFlexAddr("Virtual address (hex string '0x...' or uint64 integer)", "0x140001000"),
		"symbol_name":   oaStr("Optional symbol/function name", "main"),
		"action":        oaStr("Short verb phrase", "Parse 64-hex input"),
		"technique":     oaStr("Short mechanism tag", "Option<[u8; 32]>"),
		"details":       oaArr(oaStr("Concise technical bullet"), "2-3 concise technical bullets rendered on the card"),
		"status":        oaEnum("confirmed (solid) or inferred (dashed)", []string{"confirmed", "inferred"}, "confirmed"),
		"evidence_refs": oaArr(oaStr("Task-scoped evidence ref (fact:<id>, finding:<id>, annotation:<id>, activity:<id>)"), "Verified task evidence refs"),
		"row":           oaInt("Optional explicit layout row hint (1-4)", 1),
	}, "id", "title")

	flowEdgeSchema := oaObj(map[string]any{
		"from":          oaStr("Source stage ID (must exist in stages[])", "entry_parse"),
		"to":            oaStr("Target stage ID (must exist in stages[])", "verify_gate"),
		"label":         oaStr("Concise transition or branch condition label", "valid 64-hex -> [u8; 32]"),
		"kind":          oaEnum("Canonical visual edge kind", []string{"flow", "branch_real", "decoy", "hook", "data_mutate", "unpack", "ipc"}, "branch_real"),
		"status":        oaEnum("confirmed (solid arrow) or inferred (dashed arrow)", []string{"confirmed", "inferred"}, "confirmed"),
		"evidence_refs": oaArr(oaStr("Task-scoped evidence ref"), "Verified task evidence refs"),
	}, "from", "to")

	flowGraphSchema := oaObj(map[string]any{
		"title":       oaStr("Diagram title", "Execution Flow — sample.exe"),
		"summary_bar": oaStr("Concise top summary pill", "Entry Parser -> Verify Gate (real branch)"),
		"layout":      oaEnum("Layout hint", []string{"two_row_zigzag", "main_chain_branch", "three_lanes"}, "two_row_zigzag"),
		"source_note": oaStr("Optional source attribution note"),
		"stages":      oaArr(flowStageSchema, "Declared execution stages"),
		"edges":       oaArr(flowEdgeSchema, "Directed transitions referencing declared stage IDs"),
	}, "title", "stages")

	flowProvSchema := oaObj(map[string]any{
		"total_confirmed_stages":  oaInt("Total confirmed stages", 2),
		"backed_confirmed_stages": oaInt("Confirmed stages with valid task evidence_refs", 2),
		"total_confirmed_edges":   oaInt("Total confirmed edges", 1),
		"backed_confirmed_edges":  oaInt("Confirmed edges with valid task evidence_refs", 1),
		"is_legacy":               oaBool("True only for legacy graphs with zero evidence_refs", false),
		"unbacked_stage_ids":      oaArr(oaStr("Stage ID"), "Confirmed stage IDs lacking valid refs"),
		"unbacked_edge_keys":      oaArr(oaStr("from->to"), "Confirmed edge keys lacking valid refs"),
		"resolved_refs":           map[string]any{"type": "object", "description": "Map of ref string -> resolution metadata"},
	}, "total_confirmed_stages", "backed_confirmed_stages", "total_confirmed_edges", "backed_confirmed_edges")

	return []brainAPIEndpointDoc{
		// 1. Discovery & Handoff
		{
			Group:          "Discovery & Handoff",
			Method:         "GET",
			Path:           "/api/brain/docs",
			Summary:        "Fetch this External Brain & RE API manual (Markdown default, or ?format=json)",
			QueryParams:    []string{"format=markdown|json"},
			ResponseStatus: "200",
			ResponseMIME:   "text/markdown",
			ResponseSchema: map[string]any{"type": "string", "description": "Markdown manual (or JSON catalog when ?format=json)"},
		},
		{
			Group:          "Discovery & Handoff",
			Method:         "GET",
			Path:           "/api/openapi.json",
			Summary:        "Machine-readable OpenAPI 3.1.0 spec for REartex External Brain & RE endpoints",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"openapi":    oaStr("OpenAPI version", "3.1.0"),
				"info":       map[string]any{"type": "object"},
				"paths":      map[string]any{"type": "object"},
				"components": map[string]any{"type": "object"},
			}, "openapi", "info", "paths"),
		},
		{
			Group:          "Discovery & Handoff",
			Method:         "GET",
			Path:           "/api/tasks",
			Summary:        "List tasks (id, name, domain, status, paused, goal)",
			ResponseStatus: "200",
			ResponseSchema: oaArr(oaObj(map[string]any{
				"id":     oaStr("Task ID", "16"),
				"name":   oaStr("Task name"),
				"domain": oaStr("Task domain (re|pentest)", "re"),
				"status": oaStr("Resolved status (running|paused|done|stopped)", "paused"),
				"paused": oaBool("Whether internal engine is paused", true),
				"goal":   oaStr("Primary task goal"),
			}, "id", "name", "status"), "Task summaries"),
		},
		{
			Group:          "Discovery & Handoff",
			Method:         "GET",
			Path:           "/api/tasks/{id}/brain/handoff",
			Summary:        "1-call SVG-free task resume snapshot (pinned open goals, active intents, origin, math_models, dead_ends, findings with finding_id+evidence_ref, artifacts, symbols, annotations, flow summary, solver_jobs, solver_env, skills)",
			QueryParams:    []string{"format=json|markdown", "goals_limit=100", "before_goal_id=0", "intents_limit=200", "before_intent_id=0", "facts_limit=200", "before_fact_id=0", "findings_limit=200", "before_finding_id=0"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"task_id":          oaInt("Numeric task ID", 16),
				"name":             oaStr("Task title"),
				"domain":           oaStr("Domain", "re"),
				"status":           oaStr("Resolved status", "paused"),
				"paused":           oaBool("True when internal workers are paused", true),
				"goal":             oaStr("Primary goal"),
				"docs_url":         oaStr("API manual path", "/api/brain/docs"),
				"openapi_url":      oaStr("OpenAPI spec path", "/api/openapi.json"),
				"origin_fact_id":   oaInt("Origin fact node ID", 269),
				"resume_rules":     oaArr(oaStr("Rule"), "Resume contract rules"),
				"goals":            oaArr(oaObj(map[string]any{"id": oaInt("Goal node ID"), "state": oaStr("open|met"), "text": oaStr("Goal text")}, "id", "state", "text"), "Task goals (open goals pinned)"),
				"open_intents":     oaArr(oaObj(map[string]any{"id": oaInt("Intent ID"), "state": oaStr("open|running"), "summary": oaStr("Summary")}, "id", "state", "summary"), "Active intents"),
				"done_intents":     oaArr(oaObj(map[string]any{"id": oaInt("Intent ID"), "state": oaStr("done"), "summary": oaStr("Summary")}, "id", "state", "summary"), "Completed intents"),
				"inactive_intents": oaArr(oaObj(map[string]any{"id": oaInt("Intent ID"), "state": oaStr("blocked|exhausted|stopped|deleted"), "summary": oaStr("Summary")}, "id", "state", "summary"), "Blocked/stopped intents"),
				"math_models":      oaArr(factItemSchema, "Pinned structured math_model facts"),
				"dead_ends":        oaArr(factItemSchema, "Pinned scoped dead_end facts"),
				"facts":            oaArr(factItemSchema, "Paged + pinned task facts"),
				"findings":         oaArr(oaObj(map[string]any{"id": oaInt("Graph node ID"), "finding_id": oaInt("Findings table ID"), "evidence_ref": oaStr("Canonical finding ref", "finding:45"), "severity": oaStr("Severity"), "name": oaStr("Finding name"), "summary": oaStr("Summary")}, "id", "name"), "Task findings"),
				"artifacts":        oaArr(oaObj(map[string]any{"id": oaInt("Artifact ID"), "filename": oaStr("Filename"), "role": oaStr("Role"), "size": oaInt("Bytes"), "format": oaStr("Format"), "sha256": oaStr("SHA-256")}, "id", "filename", "size", "sha256"), "Attached artifacts"),
				"symbol_summaries": oaArr(oaObj(map[string]any{"artifact_id": oaInt("Artifact ID"), "filename": oaStr("Filename"), "total": oaInt("Total symbols"), "sample": oaArr(map[string]any{"type": "object"}, "Sample symbols")}, "artifact_id", "total"), "Per-artifact symbol counts"),
				"annotations":      oaArr(oaObj(map[string]any{"id": oaInt("Annotation ID"), "artifact_id": oaInt("Artifact ID"), "va": oaStr("Hex VA"), "comment": oaStr("Comment"), "status": oaStr("Status")}, "id", "artifact_id"), "Task annotations"),
				"flow_graph":       map[string]any{"type": "object", "description": "Compact SVG-free Execution Flow summary when saved"},
				"skills":           oaArr(oaObj(map[string]any{"name": oaStr("Skill name"), "description": oaStr("Description"), "api_path": oaStr("Skill file URL")}, "name", "api_path"), "Matching RE skills"),
				"solver_jobs":      oaArr(map[string]any{"type": "object"}, "Recent async solver jobs"),
				"solver_env":       map[string]any{"type": "object", "description": "Probed backend Python environment"},
				"counts":           map[string]any{"type": "object", "description": "Entity counts summary"},
			}, "task_id", "status", "goals", "open_intents", "facts", "findings", "artifacts"),
		},
		{
			Group:          "Discovery & Handoff",
			Method:         "GET",
			Path:           "/api/skills",
			Summary:        "List all shipped REartex skills (including re-artex-api, re-methodology, re-solvers-and-crypto, etc.)",
			ResponseStatus: "200",
			ResponseSchema: oaArr(oaObj(map[string]any{
				"name":        oaStr("Skill directory name", "re-artex-api"),
				"description": oaStr("Skill summary"),
			}, "name"), "Available skills"),
		},
		{
			Group:          "Discovery & Handoff",
			Method:         "GET",
			Path:           "/api/skills/{name}/files/{file}",
			Summary:        "Read a skill file or nested reference file (e.g. SKILL.md, references/z3-example.md)",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"name":    oaStr("Skill name", "re-solvers-and-crypto"),
				"file":    oaStr("Relative path (supports nested references/...)", "references/z3-example.md"),
				"content": oaStr("File UTF-8 text content"),
			}, "content"),
		},
		{
			Group:          "Discovery & Handoff",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/solver-env",
			Summary:        "Inspect truthfully probed Python packages & sandbox isolation on the REartex backend",
			QueryParams:    []string{"refresh=1"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"task_id":   oaInt("Task ID", 16),
				"summary":   oaStr("Human-readable package summary"),
				"env":       map[string]any{"type": "object", "description": "Probed interpreter and packages"},
				"isolation": map[string]any{"type": "object", "description": "Sandbox mode and network policy"},
			}, "task_id", "summary", "env"),
		},

		// 2. Goals, Intents & Activities
		{
			Group:       "Goals, Intents & Activities",
			Method:      "POST",
			Path:        "/api/tasks/{id}/goals",
			Summary:     "Add a goal to a task (set keep_paused=true or ?keep_paused=1 for external-only paused tasks)",
			QueryParams: []string{"keep_paused=1", "no_revive=1"},
			RequestSchema: oaObj(map[string]any{
				"text":        oaStr("Goal description", "Verify byte count of sample artifact"),
				"keep_paused": oaBool("When true on a paused task, keeps internal planner/workers paused", true),
			}, "text"),
			RequestExample: map[string]any{"text": "Verify byte count of sample artifact", "keep_paused": true},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"id":    oaInt("Created goal node ID", 270),
				"state": oaStr("Goal state", "open"),
				"text":  oaStr("Goal text"),
			}, "id"),
		},
		{
			Group:   "Goals, Intents & Activities",
			Method:  "POST",
			Path:    "/api/tasks/{id}/brain/intents",
			Summary: "Record one question per intent and link it to the evidence that prompted it (default state='running')",
			RequestSchema: oaObj(map[string]any{
				"summary":    oaStr("Concise intent summary", "Phase 1: Static triage and byte verification"),
				"rationale":  oaStr("Why this step matters", "Confirm input format before modeling"),
				"priority":   oaInt("Priority 1-10 (default 5)", 5),
				"parent_ids": oaArr(oaInt("Fact id or finding_node_id in this task", 269), "List the evidence behind a follow-up. Use [] for an independent branch from Start. Omitting parent_ids defaults to Start and can return a warning."),
				"state":      oaEnum("Initial state (default running; 'completed' normalized to 'done')", []string{"open", "running", "done", "blocked"}, "running"),
				"worker":     oaStr("Worker label (default 'external-brain')", "external-brain"),
			}, "summary"),
			RequestExample: map[string]any{
				"summary":    "Reconcile the dates in two sources",
				"rationale":  "The sources describe the same observation on different dates",
				"parent_ids": []int64{269, 270},
				"state":      "running",
				"worker":     "external-brain",
			},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"id":          oaInt("Created intent node ID", 271),
				"node":        map[string]any{"type": "object", "description": "Persisted exploration intent node"},
				"activity_id": oaInt("Emitted round activity ID", 2101),
				"warning":     oaStr("Advisory when parent_ids was omitted despite prior evidence. The intent was created.", "Intent created as an independent branch."),
			}, "id", "activity_id"),
		},
		{
			Group:   "Goals, Intents & Activities",
			Method:  "PATCH",
			Path:    "/api/tasks/{id}/brain/intents/{iid}",
			Summary: "Update intent state and optional summary / blocked_reason",
			RequestSchema: oaObj(map[string]any{
				"state":          oaEnum("Target state ('completed' normalized to 'done')", []string{"open", "running", "done", "blocked", "exhausted"}, "done"),
				"summary":        oaStr("Completion or status note", "Triage verified"),
				"blocked_reason": oaStr("Optional blocker reason when state='blocked'", "Missing companion key"),
				"worker":         oaStr("Worker label", "external-brain"),
			}, "state"),
			RequestExample: map[string]any{"state": "done", "summary": "Triage verified", "worker": "external-brain"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"node":        map[string]any{"type": "object", "description": "Updated intent node"},
				"activity_id": oaInt("Emitted result activity ID", 2109),
			}, "node", "activity_id"),
		},
		{
			Group:   "Goals, Intents & Activities",
			Method:  "POST",
			Path:    "/api/tasks/{id}/brain/activity",
			Summary: "Emit an external_reported activity record (always stamped execution_origin='external_reported')",
			RequestSchema: oaObj(map[string]any{
				"intent_id": oaInt("Optional linked intent ID", 271),
				"kind":      oaEnum("Activity kind (default tool_result)", []string{"tool_result", "text", "round", "thinking", "tool_use", "result"}, "tool_result"),
				"tool":      oaStr("Tool name", "local_inspect"),
				"summary":   oaStr("Short activity summary", "Parsed header fields"),
				"detail":    oaStr("Detailed verbatim output", "format=PE64 sections=6"),
				"is_error":  oaBool("True if the step failed", false),
				"worker":    oaStr("Worker label", "external-brain"),
			}, "summary"),
			RequestExample: map[string]any{"intent_id": 271, "kind": "tool_result", "tool": "local_inspect", "summary": "Parsed header fields"},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"id":               oaInt("Created activity ID", 2102),
				"activity_id":      oaInt("Created activity ID", 2102),
				"execution_origin": oaStr("Always external_reported", "external_reported"),
				"activity":         activityObjSchema,
			}, "id", "activity_id", "execution_origin"),
		},
		{
			Group:          "Goals, Intents & Activities",
			Method:         "GET",
			Path:           "/api/tasks/{id}/brain/activity",
			Summary:        "List task activities (read-only; creates no new activity). Filter by intent_id, after sequence, and limit.",
			QueryParams:    []string{"intent_id=0", "after=0", "limit=50"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"activities": oaArr(activityObjSchema, "Recorded task activities"),
				"count":      oaInt("Number of returned activities", 5),
			}, "activities", "count"),
		},
		{
			Group:          "Goals, Intents & Activities",
			Method:         "GET",
			Path:           "/api/tasks/{id}/brain/activity/{aid}",
			Summary:        "Read one activity's full original output (`detail`), `summary`, `metadata`, `tool_use_id`, and `execution_origin` (read-only; creates no new activity)",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"id":       oaInt("Activity ID", 2108),
				"summary":  oaStr("Activity summary"),
				"detail":   oaStr("Full original stdout/stderr/detail body"),
				"activity": activityObjSchema,
			}, "id", "summary", "detail", "activity"),
		},

		// 3. Facts, Findings & Goal Proof
		{
			Group:   "Facts, Findings & Goal Proof",
			Method:  "POST",
			Path:    "/api/tasks/{id}/brain/facts",
			Summary: "Append a fact, structured math_model, or scoped dead_end (facts are append-only; returns id + evidence_ref 'fact:<id>')",
			RequestSchema: oaObj(map[string]any{
				"intent_id":   oaInt("Linked intent node ID", 271),
				"fact_type":   oaEnum("Fact classification (default observation)", []string{"observation", "math_model", "dead_end", "hypothesis", "milestone"}, "observation"),
				"source":      oaEnum("Evidence source (default tool_output)", []string{"tool_output", "operator_input", "inference", "target_response"}, "tool_output"),
				"confidence":  oaEnum("Confidence level (default observed)", []string{"observed", "derived", "inferred"}, "observed"),
				"activity_id":            oaInt("Pass activity_id from /re/solve or /analyze for backend_executed provenance", 2108),
				"provenance_activity_id": oaInt("Accepted alias of activity_id (matching /brain/handoff output); conflicts with activity_id return HTTP 400", 2108),
				"summary":     oaStr("Concise factual summary", "Verified artifact length is 16 bytes"),
				"detail":      oaStr("Optional extended detail"),
				"evidence":    oaStr("Optional verbatim output lines", "len=16 sha256=..."),
				"structured":  map[string]any{"type": "object", "description": "Machine-readable JSON object for math_model (params, equations, test_vectors, mutation_checks)"},
				"scope":       map[string]any{"type": "object", "description": "Machine-readable JSON object for dead_end (exact tested bounds, variants, family)"},
				"model_ref":   oaStr("Optional version tag for math_model", "checker_v1"),
				"worker":      oaStr("Worker label", "external-brain"),
			}, "summary"),
			RequestExample: map[string]any{
				"intent_id":   271,
				"fact_type":   "observation",
				"source":      "tool_output",
				"confidence":  "observed",
				"activity_id": 2108,
				"summary":     "Verified artifact length is 16 bytes",
				"evidence":    "len=16",
			},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"id":               oaInt("Created fact node ID", 277),
				"evidence_ref":     oaStr("Canonical ref for flow/annotations", "fact:277"),
				"fact_type":        oaStr("Persisted fact_type", "observation"),
				"provenance":       oaStr("verified_activity | external_reported_activity | operator | inference | unverified", "verified_activity"),
				"execution_origin": oaStr("backend_executed | external_reported | operator", "backend_executed"),
				"confidence":       oaStr("observed | derived | inferred", "observed"),
				"note":             oaStr("Optional provenance note"),
				"warning":          oaStr("Optional non-blocking schema warning when math_model lacks structured or dead_end lacks scope"),
				"node":             map[string]any{"type": "object"},
			}, "id", "evidence_ref", "provenance", "execution_origin", "confidence"),
			Notes: "Omitting structured on math_model or scope on dead_end succeeds with a non-blocking warning. Never attribute wider local sweeps to a narrower backend activity_id.",
		},
		{
			Group:   "Facts, Findings & Goal Proof",
			Method:  "POST",
			Path:    "/api/tasks/{id}/brain/findings",
			Summary: "Record an intermediate or final finding (deduped by vulnclass+name; returns finding_id, finding_node_id, and evidence_ref 'finding:<finding_id>')",
			RequestSchema: oaObj(map[string]any{
				"intent_id": oaInt("Optional intent node ID", 271),
				"vulnclass": oaStr("Finding category", "reverse_engineering"),
				"name":      oaStr("Descriptive title (>=4 chars)", "Clean Checker Math Model"),
				"severity":  oaEnum("Severity level", []string{"info", "low", "medium", "high", "critical"}, "info"),
				"summary":   oaStr("Technical summary (>=8 chars)", "Verified clean checker algorithm and parameters"),
				"evidence":  oaStr("Supporting coordinates and proof"),
				"artifact_bindings": oaArr(oaObj(map[string]any{
					"artifact_id": oaInt("Artifact ID", 43),
					"role":        oaStr("proof | supporting | unpatched_baseline | patched_target", "proof"),
					"symbol_name": oaStr("Optional symbol name", "verify_gate"),
					"va":          oaFlexAddr("Virtual address (hex string or uint64)", "0x140001200"),
					"rva":         oaFlexAddr("Optional RVA", "0x1200"),
					"file_offset": oaFlexAddr("Optional file offset", "0x400"),
					"byte_len":    oaInt("Optional byte length", 32),
					"excerpt":     oaStr("Optional excerpt"),
					"note":        oaStr("Optional note"),
				}, "artifact_id"), "Optional coordinate bindings"),
				"worker": oaStr("Worker label", "external-brain"),
			}, "vulnclass", "summary"),
			RequestExample: map[string]any{
				"intent_id": 271,
				"vulnclass": "reverse_engineering",
				"severity":  "info",
				"name":      "Clean Checker Math Model",
				"summary":   "Verified clean checker algorithm and parameters",
			},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"finding_id":        oaInt("Findings table ID", 45),
				"finding_node_id":   oaInt("Exploration graph node ID", 274),
				"evidence_ref":      oaStr("Canonical evidence ref", "finding:45"),
				"artifact_bindings": oaArr(map[string]any{"type": "object"}, "Saved bindings"),
				"deduplicated":      oaBool("True if matched an existing finding with same vulnclass+name", false),
			}, "finding_id", "finding_node_id", "evidence_ref"),
		},
		{
			Group:   "Facts, Findings & Goal Proof",
			Method:  "POST",
			Path:    "/api/tasks/{id}/brain/goals/{gid}/prove",
			Summary: "Mark a goal met using a verified fact/finding node (checker goals require backend_executed, non-error tool_result evidence)",
			RequestSchema: oaObj(map[string]any{
				"evidence_id": oaInt("Verified fact or finding node ID of this task", 277),
				"reason":      oaStr("Concise proof justification", "Unmodified checker acceptance + negative control verified in activity 2108"),
				"worker":      oaStr("Worker label", "external-brain"),
			}, "evidence_id"),
			RequestExample: map[string]any{"evidence_id": 277, "reason": "Verified in backend activity 2108"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"ok":          oaBool("True when goal marked met", true),
				"goal_id":     oaInt("Goal node ID", 270),
				"evidence_id": oaInt("Evidence node ID", 277),
			}, "ok", "goal_id"),
		},

		// 4. Python Solver & Async Checkpointed Jobs
		{
			Group:   "Backend Python Solver & Async Jobs",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/solve",
			Summary: "Run a Python script on the REartex backend (200 on completion, 202 with job_id for a running job when auto_promote is enabled, 409 on checkpoint_key conflict). The execution timeout still applies.",
			RequestSchema: oaObj(map[string]any{
				"script":          oaStr("Python source code to execute on backend", "import os; print('bytes=' + str(os.path.getsize(os.environ['ARTEX_ARTIFACT_PATH'])))"),
				"runtime":         oaStr("Optional solver runtime: python (default, native with unicorn/capstone/keystone/triton/pyvex/angr/lief/flint/galois/gmpy2/z3) | sage (sage --python with SageMath+fpylll) | wsl_python (Linux Python with fpylll/angr/triton/keystone/lief)", "python"),
				"intent_id":       oaInt("Optional linked intent node ID", 271),
				"artifact_id":     oaInt("Optional artifact ID (exposes ARTEX_ARTIFACT_PATH)", 43),
				"wait_seconds":    oaInt("Sync wait window before auto-promoting to a background job (default 30, max 180)", 30),
				"timeout_seconds": oaInt("Total job timeout in seconds (default 600, max 3600)", 600),
				"auto_promote":    oaBool("Default true. Continue in background after wait_seconds within the execution budget. Disabling promotion caps the timeout at 180s.", true),
				"checkpoint_key":  oaStr("Optional checkpoint key (exclusive writer lock shared with async jobs)", "verify_run"),
				"worker":          oaStr("Worker label", "external-brain"),
			}, "script"),
			RequestExample: map[string]any{
				"script":          "print('ok')",
				"intent_id":       271,
				"wait_seconds":    30,
				"timeout_seconds": 600,
			},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"id":                  oaInt("Recorded tool_result activity ID", 2108),
				"activity_id":         oaInt("Recorded tool_result activity ID (pass to POST /brain/facts)", 2108),
				"job_id":              oaStr("Underlying managed solver job ID", "job_1796807272_3"),
				"status":              oaStr("completed | failed | running (when auto-promoted via 202)", "completed"),
				"promoted":            oaBool("True when HTTP 202 auto-promoted to a background job", false),
				"elapsed_seconds":     map[string]any{"type": "number", "description": "Elapsed runtime in seconds"},
				"execution_origin":    oaStr("Always backend_executed", "backend_executed"),
				"runtime":             oaStr("Actual solver runtime executed (python, sage, or wsl_python)", "python"),
				"checkpoint_key":      oaStr("Checkpoint key"),
				"checkpoint_dir":      oaStr("Checkpoint directory path"),
				"exit_code":           oaInt("Python process exit code (0 = success)", 0),
				"stdout":              oaStr("Captured standard output", "ok\n"),
				"stderr":              oaStr("Captured standard error", ""),
				"truncated":           oaBool("True if stdout/stderr hit truncation cap", false),
				"extracted_artifacts": oaArr(map[string]any{"type": "object"}, "Artifacts written into ARTEX_EXTRACT_DIR"),
				"isolation":           map[string]any{"type": "object", "description": "Sandbox isolation diagnostics"},
			}, "id", "activity_id", "execution_origin", "exit_code", "stdout"),
			ExtraResponses: map[string]string{
				"202": "Accepted — script exceeded wait_seconds and was auto-promoted to a live background job (poll GET /api/tasks/{id}/re/solve/jobs/{jid} or cancel)",
				"409": "Conflict — another sync or async solver holds the same (task_id, checkpoint_key)",
			},
		},
		{
			Group:   "Backend Python Solver & Async Jobs",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/solve/jobs",
			Summary: "Start a non-blocking async checkpointed Python solver job (default 600s, max 3600s; mounts ARTEX_CHECKPOINT_DIR & ARTEX_CHECKPOINT_FILE)",
			RequestSchema: oaObj(map[string]any{
				"script":             oaStr("Python source (required unless resume_from_job_id is set)", "print('sweep started')"),
				"runtime":            oaStr("Optional solver runtime: python (default) | sage | wsl_python", "python"),
				"intent_id":          oaInt("Optional linked intent ID", 276),
				"artifact_id":        oaInt("Optional artifact ID", 43),
				"timeout_seconds":    oaInt("Timeout in seconds (default 600, max 3600)", 600),
				"checkpoint_key":     oaStr("Exclusive checkpoint namespace per task", "sweep_v1"),
				"resume_from_job_id": oaStr("Optional previous job ID to resume"),
				"label":              oaStr("Human-readable label", "bounded-sweep"),
				"worker":             oaStr("Worker label", "external-brain"),
			}),
			RequestExample: map[string]any{"script": "print('sweep started')", "checkpoint_key": "sweep_v1", "timeout_seconds": 600, "label": "bounded-sweep"},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"job": map[string]any{"type": "object", "description": "Created SolverJob metadata including id, status, checkpoint_key, checkpoint_dir"},
			}, "job"),
			ExtraResponses: map[string]string{
				"409": "Conflict — another active solver holds the same (task_id, checkpoint_key)",
			},
		},
		{
			Group:          "Backend Python Solver & Async Jobs",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/solve/jobs",
			Summary:        "List async solver jobs (or GET /api/tasks/{id}/re/solve/jobs/{jid} for one job's live status, stdout_tail, checkpoint preview & result_activity_id)",
			QueryParams:    []string{"limit=20"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"jobs": oaArr(map[string]any{"type": "object"}, "Async solver jobs"),
			}, "jobs"),
		},
		{
			Group:          "Backend Python Solver & Async Jobs",
			Method:         "POST",
			Path:           "/api/tasks/{id}/re/solve/jobs/{jid}/cancel",
			Summary:        "Cancel a running async solver job while preserving checkpoint files on disk",
			RequestSchema:  oaObj(map[string]any{}),
			RequestExample: map[string]any{},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"job": map[string]any{"type": "object", "description": "Cancelled SolverJob state"},
			}, "job"),
		},
		{
			Group:   "Backend Python Solver & Async Jobs",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/solve/jobs/{jid}/resume",
			Summary: "Resume an interrupted/cancelled/timed_out async solver job from its checkpoint directory",
			RequestSchema: oaObj(map[string]any{
				"timeout_seconds": oaInt("Optional timeout override in seconds", 600),
				"label":           oaStr("Optional label", "sweep-resumed"),
				"script":          oaStr("Optional updated Python script override"),
				"worker":          oaStr("Optional worker label", "external-brain"),
			}),
			RequestExample: map[string]any{"timeout_seconds": 600, "label": "sweep-resumed"},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"job": map[string]any{"type": "object", "description": "Resumed SolverJob metadata"},
			}, "job"),
		},

		// 5. RE Artifacts, Symbols, Xrefs, Providers & Annotations
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/artifacts",
			Summary:        "List artifacts attached to the task (use GET /api/tasks/{id}/re/artifacts/{aid} for metadata, sections, imports, exports, hardening)",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"artifacts": oaArr(oaObj(map[string]any{"id": oaInt("Artifact ID"), "filename": oaStr("Filename"), "size": oaInt("Size"), "format": oaStr("Format"), "sha256": oaStr("SHA-256")}, "id", "filename"), "Task artifacts"),
			}, "artifacts"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/artifacts/{aid}/bytes",
			Summary:        "Read raw bytes + hexdump from an artifact",
			QueryParams:    []string{"va=0x...", "rva=0x...", "file_offset=0x...", "len=128"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"coordinates": map[string]any{"type": "object"},
				"length":      oaInt("Bytes returned", 64),
				"hex":         oaStr("Lowercase hex string"),
				"hexdump":     oaStr("Formatted ASCII hexdump"),
			}, "length", "hex"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/artifacts/{aid}/strings",
			Summary:        "Search static strings in an artifact",
			QueryParams:    []string{"q=substring", "limit=100"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"strings": oaArr(map[string]any{"type": "object"}, "Matching static strings"),
			}, "strings"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/artifacts/{aid}/symbols",
			Summary:        "List indexed symbols (task-scoped overrides merged over baseline). Use GET .../symbols/{sid} or .../symbols/0?va=0x...&name=... for disasm/pseudocode",
			QueryParams:    []string{"kind", "category", "q", "va=0x...", "sort", "offset=0", "limit=300"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"symbols": oaArr(map[string]any{"type": "object"}, "Indexed symbols"),
				"total":   oaInt("Total matching symbols", 35),
				"counts":  map[string]any{"type": "object"},
			}, "symbols", "total"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/artifacts/{aid}/xrefs",
			Summary:        "List task-scoped + baseline xrefs (optionally filtered by ?va=0x... or ?symbol=...)",
			QueryParams:    []string{"va=0x...", "symbol", "limit=200"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"xrefs": oaArr(map[string]any{"type": "object"}, "Cross-references"),
			}, "xrefs"),
		},
		{
			Group:       "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:      "POST",
			Path:        "/api/re/artifacts/upload",
			Summary:     "Upload a binary/unpacked artifact (raw bytes or multipart 'file') into the quarantine vault and attach it to a task (optionally linked via parent_artifact_id)",
			QueryParams: []string{"task_id=<id>", "filename=<name>", "role=primary|extracted|companion", "parent_artifact_id=<aid>", "provenance=<tag>"},
			RequestSchema: oaObj(map[string]any{
				"file":               oaStr("Multipart file upload field (or send raw binary body with ?filename=...)"),
				"parent_artifact_id": oaInt("Optional parent artifact ID (query or form field) to link unpacked child lineage", 60),
				"role":               oaStr("Optional role: primary | extracted | companion", "extracted"),
				"provenance":         oaStr("Optional provenance tag (e.g. static_unpack)", "static_unpack"),
			}),
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"id":                 oaInt("Created/attached artifact ID", 61),
				"filename":           oaStr("Artifact filename", "sample_unpacked.exe"),
				"format":             oaStr("Detected binary format (pe|elf|macho|dex|apk|raw-binary)", "pe"),
				"size":               oaInt("Byte size", 409600),
				"sha256":             oaStr("SHA-256 hex digest"),
				"parent_artifact_id": oaInt("Linked parent artifact ID when provided", 60),
			}, "id", "filename", "format", "sha256"),
		},
		{
			Group:       "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:      "POST",
			Path:        "/api/tasks/{id}/re/artifacts/{aid}/import",
			Summary:     "Import task-scoped symbols/functions/xrefs JSON (default isolated to this task; pass ?shared=1 for shared baseline; inspect warnings for missing xrefs/size/disasm)",
			QueryParams: []string{"provider=external-static|rizin|ida|ghidra", "shared=0|1"},
			RequestSchema: oaObj(map[string]any{
				"provider": oaStr("Provider tag", "external-static"),
				"functions": oaArr(oaObj(map[string]any{
					"name":        oaStr("Function name", "verify_gate"),
					"va":          oaFlexAddr("Virtual address (hex string or uint64)", "0x140001200"),
					"rva":         oaFlexAddr("Optional RVA", "0x1200"),
					"file_offset": oaFlexAddr("Optional file offset", "0x400"),
					"size":        oaFlexAddr("Optional byte size", "0x80"),
					"section":     oaStr("Optional section", ".text"),
					"signature":   oaStr("Optional signature"),
					"disasm":      oaStr("Optional disassembly"),
					"pseudocode":  oaStr("Optional pseudocode"),
				}, "name"), "Imported function definitions"),
				"symbols": oaArr(oaObj(map[string]any{
					"name": oaStr("Symbol name", "g_targets"),
					"kind": oaStr("Symbol kind", "data"),
					"va":   oaFlexAddr("Virtual address (hex string or uint64)", "0x1406C2690"),
					"size": oaFlexAddr("Optional size", "0x100"),
				}, "name"), "Imported non-function symbols"),
				"xrefs": oaArr(oaObj(map[string]any{
					"from_symbol": oaStr("Caller symbol", "main"),
					"from_va":     oaFlexAddr("Caller VA", "0x140001000"),
					"to_symbol":   oaStr("Target symbol", "verify_gate"),
					"to_va":       oaFlexAddr("Target VA", "0x140001200"),
					"kind":        oaStr("call | jump | data_read | data_write", "call"),
				}), "Imported cross-references"),
			}),
			RequestExample: map[string]any{
				"provider":  "external-static",
				"functions": []map[string]any{{"name": "verify_gate", "va": "0x140001200", "size": "0x80"}},
				"xrefs":     []map[string]any{{"from_symbol": "main", "from_va": "0x140001000", "to_symbol": "verify_gate", "to_va": "0x140001200", "kind": "call"}},
			},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"id":          oaInt("Analysis record ID", 12),
				"artifact_id": oaInt("Artifact ID", 43),
				"provider":    oaStr("Provider", "external-static"),
				"summary":     map[string]any{"type": "object"},
				"warnings":    oaArr(oaStr("Import completeness warning"), "Warnings if function symbols were imported without xrefs, sizes, or disasm/pseudocode"),
			}, "id", "artifact_id", "provider"),
		},
		{
			Group:          "Discovery & Session Handoff",
			Method:         "GET",
			Path:           "/api/re/providers",
			Summary:        "List static analysis providers (ida, persistent idalib runtime, kuna, ghidra, die, upx, llvm-objdump, jadx, dnspy, rizin) and availability status",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"providers": oaArr(map[string]any{"type": "object"}, "Detected provider status entries"),
				"idalib":    map[string]any{"type": "object", "description": "Persistent headless IDA idalib runtime status and active session count"},
			}, "providers"),
		},
		{
			Group:   "Discovery & Session Handoff",
			Method:  "PATCH",
			Path:    "/api/tasks/{id}",
			Summary: "Update task metadata, including RE network_policy ('offline' | 'restricted') and re_profile",
			RequestSchema: oaObj(map[string]any{
				"name":            oaStr("Optional task display name", "Malware Analysis: Sample"),
				"pinned":          oaBool("Optional pin flag"),
				"plan_quiet_mode": oaBool("Optional planner quiet mode toggle"),
				"target_gate":     oaBool("Optional target gate toggle"),
				"network_policy":  oaEnum("RE network policy override (malware_defensive defaults to 'restricted'; other RE objectives default to 'offline')", []string{"offline", "restricted"}, "restricted"),
				"re_profile":      map[string]any{"type": "object", "description": "Optional full RE profile replacement"},
			}),
			RequestExample: map[string]any{"network_policy": "restricted"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"id":         oaStr("Task ID", "42"),
				"name":       oaStr("Updated task name", "Malware Analysis: Sample"),
				"re_profile": map[string]any{"type": "object"},
			}, "id"),
		},
		{
			Group:   "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/artifacts/{aid}/analyze",
			Summary: "Run a built-in static provider (die|upx|llvm-objdump|ida|kuna|ghidra|jadx|dnspy|rizin) and earn backend_executed activity_id (auto-promotes long runs to HTTP 202 background job with per-artifact dedup lock)",
			RequestSchema: oaObj(map[string]any{
				"provider":         oaEnum("Static analysis provider", []string{"die", "upx", "llvm-objdump", "ida", "kuna", "ghidra", "jadx", "dnspy", "rizin"}, "die"),
				"start_address":    oaStr("Optional start hex VA (for llvm-objdump)", "0x140001000"),
				"stop_address":     oaStr("Optional stop hex VA", "0x140001400"),
				"target_addresses": oaStr("Optional comma-separated hex VAs (recommended on large rebuilt binaries to inspect patched functions without re-analyzing static libraries)", "0x140001000,0x140001200"),
				"deobfuscate":      oaStr("Optional kuna --deobfuscate mode (auto|off|devirtualize)", "devirtualize"),
				"assertions":       oaArr(oaStr("Inline kuna --assert directive", "jumptable 0x1000e9ab 0x1000e9c0"), "Optional inline kuna assertions"),
				"async":            oaBool("If true, return HTTP 202 immediately with job_id while analysis runs in background", false),
				"wait_seconds":     oaInt("Optional sync wait window (1..300s, default 120s) before auto-promoting to HTTP 202", 120),
				"intent_id":        oaInt("Optional linked intent ID", 271),
				"worker":           oaStr("Worker label", "external-brain"),
			}, "provider"),
			RequestExample: map[string]any{"provider": "die", "intent_id": 271},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"activity_id":         oaInt("Recorded backend_executed activity ID", 2105),
				"analysis_record":     map[string]any{"type": "object"},
				"symbols_imported":    oaInt("Symbols imported", 0),
				"xrefs_imported":      oaInt("Xrefs imported", 0),
				"extracted_artifacts": oaArr(map[string]any{"type": "object"}, "Extracted child artifacts"),
			}, "activity_id", "analysis_record"),
			ExtraResponses: map[string]string{
				"202": "Accepted — long-running analysis promoted to (or joined an identical already-running) detached background job; poll GET /api/tasks/{id}/re/analyze/jobs/{jid}",
				"409": "Conflict — another analysis job for the same (task_id, artifact_id, provider) is already running with different parameters (target_addresses/deobfuscate/assertions); poll or cancel active_job first",
			},
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/analyze/jobs",
			Summary:        "List background static-provider analysis jobs for a task (or GET /api/tasks/{id}/re/analyze/jobs/{jid} to poll one job's live status and final result)",
			QueryParams:    []string{"limit=30"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"jobs":  oaArr(map[string]any{"type": "object"}, "Recent/running analyze job snapshots"),
				"count": oaInt("Job count", 1),
			}),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "POST",
			Path:           "/api/tasks/{id}/re/analyze/jobs/{jid}/cancel",
			Summary:        "Cancel a running background static-provider analysis job and release its per-artifact dedup lock",
			RequestSchema:  oaObj(map[string]any{}),
			RequestExample: map[string]any{},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"job_id": oaStr("Cancelled job ID", "ajob_1798010000_1"),
				"status": oaStr("Job status", "cancelled"),
			}),
		},
		{
			Group:   "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/artifacts/{aid}/extract",
			Summary: "Unpack a compressed archive artifact (.rar/.zip/.7z/.tar/.gz, optionally password-protected) into child task artifacts and earn a backend_executed activity_id",
			RequestSchema: oaObj(map[string]any{
				"password":  oaStr("Optional archive password (also tries common CTF/malware defaults if omitted)", "infected"),
				"role":      oaStr("Optional role for extracted artifacts (default: extracted)", "extracted"),
				"intent_id": oaInt("Optional linked intent ID", 271),
				"worker":    oaStr("Worker label", "external-brain"),
			}),
			RequestExample: map[string]any{"password": "infected", "intent_id": 271},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"activity_id":         oaInt("Recorded backend_executed activity ID", 2106),
				"parent_artifact_id":  oaInt("Source archive artifact ID", 59),
				"extracted_count":     oaInt("Number of extracted artifacts ingested", 1),
				"extracted_artifacts": oaArr(map[string]any{"type": "object"}, "Extracted child artifacts"),
			}, "activity_id", "extracted_count", "extracted_artifacts"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/artifacts/{aid}/idb/ops",
			Summary:        "List recorded reversible IDB mutation operations (including idapython session exec entries) for this artifact",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"ops": oaArr(map[string]any{"type": "object"}, "Persisted RE IDB ledger operations"),
			}, "ops"),
		},
		{
			Group:   "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/artifacts/{aid}/idb/mutate",
			Summary: "Apply a batch of reversible IDB mutations (rename/retype symbols & lvars, define_type structs/enums, set_num_format with hex or IDA M-key enum:<Name>, comments, patches) via persistent idalib session with transparent idat64 fallback",
			RequestSchema: oaObj(map[string]any{
				"ops": oaArr(oaObj(map[string]any{
					"op_kind":   oaEnum("IDB mutation kind", []string{"rename_symbol", "retype_symbol", "rename_lvar", "retype_lvar", "set_comment", "set_func_comment", "define_type", "set_num_format", "patch_bytes", "nop_range", "make_code", "make_func", "make_data"}, "rename_symbol"),
					"va":        oaFlexAddr("Target virtual address (optional for define_type)", "0x140001200"),
					"new_value": oaStr("New name, prototype, C struct/enum declaration, format ('hex'|'dec'|'char'|'enum:STATUS_ACCESS_VIOLATION'), or comment", "verify_gate"),
					"target":    oaStr("Optional target local variable name or operand index for lvar/num_format ops", "v3"),
					"note":      oaStr("Optional audit note", "Clean VEH handler signature"),
				}, "op_kind"), "Ordered batch of up to 100 IDB mutations"),
				"author":  oaStr("Optional author label", "external-brain"),
				"compact": oaBool("When true, omit full disasm/pseudocode bodies from refreshed symbol summaries"),
			}, "ops"),
			RequestExample: map[string]any{
				"author": "external-brain",
				"ops": []map[string]any{
					{"op_kind": "rename_symbol", "va": "0x140001200", "new_value": "verify_gate"},
					{"op_kind": "set_num_format", "va": "0x140001240", "new_value": "enum:STATUS_ACCESS_VIOLATION"},
				},
			},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"synced_to_idb": oaBool("True when all applied ops synced into the task .i64 overlay"),
				"synced_count":  oaInt("Number of ops synced to .i64", 2),
				"total_count":   oaInt("Total ops submitted", 2),
				"backend_mode":  oaStr("Execution backend used ('idalib_session' | 'idat64_batch')", "idalib_session"),
				"elapsed_ms":    oaInt("Execution duration in milliseconds", 950),
				"activity_id":   oaInt("Recorded backend_executed activity ID in Sessions log", 2107),
				"ops":           oaArr(map[string]any{"type": "object"}, "Persisted IDB op rows"),
				"warnings":      oaArr(oaStr("Warning detail"), "Optional non-fatal warnings"),
			}, "synced_to_idb", "synced_count", "total_count"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "POST",
			Path:           "/api/tasks/{id}/re/artifacts/{aid}/idb/ops/{opID}/revert",
			Summary:        "Revert a previously applied IDB mutation op in the task ledger and .i64 overlay (logged to Sessions)",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"reverted":      oaBool("True when the op was reverted"),
				"synced_to_idb": oaBool("True when the revert synced to the task .i64"),
				"activity_id":   oaInt("Recorded backend_executed activity ID", 2108),
			}, "reverted"),
		},
		{
			Group:   "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/artifacts/{aid}/idb/session/exec",
			Summary: "Run targeted read-only or mutating IDAPython inside the persistent headless idalib session (100% logged to Sessions; mutate=true persists an 'idapython' audit op and refreshes requested VAs)",
			RequestSchema: oaObj(map[string]any{
				"script":      oaStr("IDAPython script to execute against the open headless idalib database", "import idautils; print(len(list(idautils.Functions())))"),
				"mutate":      oaBool("False (default) for read-only queries; true to save .i64 changes atomically and record an 'idapython' ledger op"),
				"refresh_vas": oaArr(oaStr("Hex VA to re-hydrate into task symbol overrides after mutate=true", "0x140001200"), "Optional VAs to refresh in PostgreSQL"),
				"note":        oaStr("Audit note shown in Sessions log", "Inspect function count"),
				"timeout_sec": oaInt("Optional timeout in seconds", 60),
				"compact":     oaBool("Omit full disasm/pseudocode from returned refreshed symbols"),
				"author":      oaStr("Optional author label", "external-brain"),
				"intent_id":   oaInt("Optional linked intent ID", 271),
			}, "script"),
			RequestExample: map[string]any{
				"script": "import idautils; print(len(list(idautils.Functions())))",
				"mutate": false,
				"note":   "Count indexed functions",
			},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"ok":              oaBool("True when script completed without exception"),
				"stdout":          oaStr("Captured stdout"),
				"stderr":          oaStr("Captured stderr"),
				"saved":           oaBool("True when mutate=true changes were saved to .i64"),
				"op_id":           oaInt("Recorded 'idapython' op ID when mutate=true", 0),
				"activity_id":     oaInt("Recorded backend_executed activity ID in Sessions log", 2109),
				"backend_mode":    oaStr("Session backend mode", "idalib_session"),
				"elapsed_ms":      oaInt("Execution duration in milliseconds", 12),
				"refreshed_count": oaInt("Number of refreshed symbol overrides", 0),
			}, "ok", "activity_id"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/idb/sessions",
			Summary:        "List active warm persistent idalib sessions for this task and runtime diagnostics",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"idalib":   map[string]any{"type": "object"},
				"sessions": oaArr(map[string]any{"type": "object"}, "Active idalib session descriptors"),
			}, "idalib", "sessions"),
		},
		{
			Group:          "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:         "DELETE",
			Path:           "/api/tasks/{id}/re/idb/sessions",
			Summary:        "Close and release active persistent idalib sessions for this task",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"closed":   oaBool("True when task sessions were closed"),
				"task_id":  oaInt("Task ID", 42),
				"sessions": oaArr(map[string]any{"type": "object"}, "Remaining sessions for this task"),
			}, "closed", "task_id"),
		},
		{
			Group:   "RE Artifacts, Symbols, Xrefs & Annotations",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/annotations",
			Summary: "Create a task-scoped RE annotation (returns id for evidence_ref 'annotation:<id>')",
			RequestSchema: oaObj(map[string]any{
				"artifact_id":  oaInt("Artifact ID", 43),
				"va":           oaFlexAddr("Virtual address (hex string or uint64)", "0x140001200"),
				"rva":          oaFlexAddr("Optional RVA", "0x1200"),
				"file_offset":  oaFlexAddr("Optional file offset", "0x400"),
				"renamed_to":   oaStr("Optional clean symbol rename", "verify_gate"),
				"label":        oaStr("Optional short tag", "checker"),
				"comment":      oaStr("Technical annotation comment (aliases 'body'/'note' also accepted)", "Core checker predicate"),
				"status":       oaEnum("Epistemic status ('verified' requires evidence_ref)", []string{"observation", "hypothesis", "verified"}, "observation"),
				"evidence_ref": oaStr("Optional traceable ref", "fact:10"),
			}, "artifact_id"),
			RequestExample: map[string]any{
				"artifact_id":  43,
				"va":           "0x140001200",
				"renamed_to":   "verify_gate",
				"comment":      "Core checker predicate",
				"status":       "observation",
				"evidence_ref": "fact:10",
			},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"id":          oaInt("Annotation ID (use as annotation:<id>)", 194),
				"task_id":     oaInt("Task ID", 16),
				"artifact_id": oaInt("Artifact ID", 43),
				"va":          oaInt("Parsed uint64 VA", 5368713728),
				"comment":     oaStr("Saved comment"),
				"status":      oaStr("Saved status", "observation"),
			}, "id", "task_id", "artifact_id"),
		},

		// 6. Execution Flow
		{
			Group:          "Execution Flow Graph",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/flow",
			Summary:        "Read saved Execution Flow JSON + provenance summary (pass ?include_svg=0 for compact output)",
			QueryParams:    []string{"include_svg=0|1"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"flow_graph": flowGraphSchema,
				"svg":        oaStr("Rendered SVG string (empty when include_svg=0)"),
				"provenance": flowProvSchema,
			}, "flow_graph"),
		},
		{
			Group:          "Execution Flow Graph",
			Method:         "PUT",
			Path:           "/api/tasks/{id}/re/flow",
			Summary:        "Save verified Execution Flow Graph (use ?strict=1 to enforce verified task evidence_refs on every confirmed stage/edge; inspect returned warnings)",
			QueryParams:    []string{"strict=1"},
			RequestSchema:  flowGraphSchema,
			RequestExample: flowExampleMap(),
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"flow_graph": flowGraphSchema,
				"svg":        oaStr("Rendered 1920x1080 SVG diagram"),
				"provenance": flowProvSchema,
				"warnings":   oaArr(oaStr("Warning message"), "Any alias, non-canonical kind, or provenance warnings"),
			}, "flow_graph", "provenance"),
			ExtraResponses: map[string]string{
				"422": "Unprocessable Entity — strict=1 rejected confirmed stages/edges lacking verified task evidence_refs",
			},
			Notes: "Break distinct verified mechanisms into separate stages rather than collapsing the whole binary into 4-6 coarse cards. Every edge from/to must reference a declared stage ID. Check response warnings for any normalized aliases or non-canonical kinds.",
		},

		// 7. Malware Intelligence Sources, Claims & Client Report Citations
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/sources",
			Summary:        "List structured external intelligence sources (title, publisher, url, publication/update/access dates, origin_type, cited_source_id, access_status)",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"sources": oaArr(map[string]any{"type": "object"}, "Recorded IntelSource rows"),
			}, "sources"),
		},
		{
			Group:   "Malware Intelligence & Client Report",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/sources",
			Summary: "Create or update an external intelligence source (returns evidence_ref 'src:<id>'; intentionally carries no blanket verified boolean)",
			RequestSchema: oaObj(map[string]any{
				"title":            oaStr("Document or post title"),
				"publisher":        oaStr("Publishing organization or researcher"),
				"url":              oaStr("Canonical http(s) URL"),
				"source_type":      oaEnum("Source category (inferred if omitted)", []string{"vendor_blog", "advisory", "sandbox", "social_post", "dataset", "news", "report", "other"}, "vendor_blog"),
				"published_at":     oaStr("Publication date"),
				"updated_at_src":   oaStr("Revision or erratum date"),
				"accessed_at":      oaStr("Analyst access date"),
				"origin_type":      oaEnum("Origin provenance", []string{"original_observation", "cited_secondary", "mixed", "unknown"}, "original_observation"),
				"cited_source_id":  oaInt("Optional upstream source ID on same task"),
				"cited_source_ref": oaStr("Fallback description if upstream original was unreachable"),
				"access_status":    oaEnum("Read depth", []string{"full_text_read", "excerpt_only", "secondary_only", "unreachable"}, "full_text_read"),
				"scope_note":       oaStr("Observation window, unit/denominator notes, or erratum details"),
			}, "title", "publisher"),
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"source":       map[string]any{"type": "object"},
				"evidence_ref": oaStr("Canonical source ref", "src:1"),
			}, "source", "evidence_ref"),
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "DELETE",
			Path:           "/api/tasks/{id}/re/sources/{sid}",
			Summary:        "Delete an external intelligence source (returns 409 intel_source_in_use with referencing_claim_ids if referenced by claims unless ?force=1)",
			QueryParams:    []string{"force=1"},
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{"ok": oaBool("Deleted", true)}, "ok"),
			ExtraResponses: map[string]string{"409": "Conflict — source is still referenced by one or more IntelClaims"},
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/intel/summary",
			Summary:        "Lightweight TI counts (sources, full_text_sources, claims, ti_lookups, iocs) without loading full dossier payloads",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"sources":           oaInt("Recorded IntelSource count", 5),
				"full_text_sources": oaInt("Sources with access_status=full_text_read", 4),
				"claims":            oaInt("Recorded IntelClaim count", 3),
				"ti_lookups":        oaInt("Persisted TI lookup history count", 2),
				"iocs":              oaInt("Recorded IOC count", 10),
			}, "sources", "full_text_sources", "claims", "ti_lookups", "iocs"),
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/ti-lookups",
			Summary:        "List persisted Threat Intelligence indicator lookup history for this task",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"ti_lookups": oaArr(oaObj(map[string]any{"id": oaInt("Stored lookup ID")}, "id"), "Saved history for this task"),
			}, "ti_lookups"),
		},
		{
			Group: "Malware Intelligence & Client Report", Method: "POST", Path: "/api/tasks/{id}/re/ti-lookup",
			Summary: "Record a lookup result in task history",
			RequestSchema: oaObj(map[string]any{
				"indicator":      oaStr("Input for this history entry"),
				"indicator_type": oaStr("Optional input type"),
				"sources":        oaArr(oaStr("Source"), "Optional source selection"),
				"request_id":     map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_.:-]{1,96}$", "description": "Optional per-task key. Reuse for an identical retry only."},
			}, "indicator"),
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"persisted": oaBool("True only when the snapshot was saved"), "id": oaInt("Positive ID when saved"),
				"any_hit": oaBool("Independent of persistence"), "persist_error": oaStr("Present if the result could not be saved"),
			}, "persisted", "any_hit"),
			ExtraResponses: map[string]string{"409": "request_id used with different inputs for this task"},
		},
		{
			Group: "Malware Intelligence & Client Report", Method: "GET", Path: "/api/tasks/{id}/re/client-report",
			Summary: "Read the saved report and its version before editing", ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{"client_report": map[string]any{
				"type": []string{"object", "null"}, "properties": map[string]any{"bundle_hash": oaStr("Version including assets"), "content_hash": oaStr("Text version")},
			}}, "client_report"),
		},
		{
			Group: "Malware Intelligence & Client Report", Method: "PUT", Path: "/api/tasks/{id}/re/client-report",
			Summary: "Save report edits. Ordinary writes without version hashes only create.",
			RequestSchema: oaObj(map[string]any{
				"title": oaStr("Title"), "language": oaStr("Report language"), "markdown": oaStr("Report body"), "updated_by": oaStr("Author"),
				"expected_bundle_hash": reportVersion, "expected_content_hash": reportContent,
				"expected_asset_hashes": map[string]any{"type": "object", "additionalProperties": oaStr("Digest from the reviewed preview")},
				"force":                 oaBool("Explicit text overwrite only"), "reapprove_assets": oaBool("Only after reviewing changed assets"),
			}), ResponseStatus: "200", ResponseSchema: reportResponse, ExtraResponses: reportConflict,
		},
		{
			Group:   "Malware Intelligence & Client Report",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/pocs/capture",
			Summary: "Render and save a clean code/ASM/hexdump/snippet PoC figure (modes: symbol, va_range for non-function raw ASM/hexdump, or snippet) with soft quality_warnings",
			RequestSchema: oaObj(map[string]any{
				"mode":            oaEnum("Capture mode", []string{"symbol", "va_range", "snippet"}, "symbol"),
				"artifact_id":     oaInt("Target artifact ID (required for symbol and va_range modes)", 43),
				"symbol_id":       oaInt("Target symbol ID (for symbol mode)", 101),
				"va":              oaStr("Start virtual address (for va_range mode)", "0x140001200"),
				"byte_len":        oaInt("Byte window length for va_range mode", 96),
				"language":        oaStr("Rendering language (symbol: pseudocode|asm|cfg|cfg_overview; va_range: asm|hexdump|cfg|cfg_overview; snippet: json|http|powershell|shell|text|asm|hexdump|llvm)", "pseudocode"),
				"start_line":      oaInt("1-based start line slice", 1),
				"end_line":        oaInt("1-based end line slice", 24),
				"theme":           oaEnum("Render theme", []string{"light", "dark"}, "light"),
				"highlight_lines": oaArr(oaInt("1-based line number", 10), "Optional highlighted lines"),
				"callouts":        oaArr(map[string]any{"type": "object"}, "Optional inline callout badges"),
				"title":           oaStr("Figure caption/title", "Exception Dispatcher — Symbolic Status Checks"),
				"behavior_group":  oaStr("Optional behavior category", "defense_evasion"),
				"evidence_ref":    oaStr("Same-task evidence ref", "fact:10"),
				"replace_poc_id":  oaInt("Optional existing PoC ID to replace in-place (bumps image_version)", 12),
			}, "title", "evidence_ref"),
			RequestExample: map[string]any{
				"mode":         "va_range",
				"artifact_id":  43,
				"va":           "0x140001200",
				"byte_len":     96,
				"language":     "asm",
				"title":        "Dispatch Entry Stub (ASM)",
				"evidence_ref": "fact:10",
			},
			ResponseStatus: "201",
			ResponseSchema: oaObj(map[string]any{
				"id":               oaInt("Saved PoC ID", 15),
				"filename":         oaStr("Stored asset filename", "poc_example.png"),
				"image_version":    oaStr("Version token for approval/preview/deletion", "sha256:abc..."),
				"quality_warnings": oaArr(oaStr("Soft pseudocode cleanliness warning"), "Advisories for raw negative constants, unrenamed vars, or sub_* calls"),
			}, "id", "filename", "image_version"),
		},
		{
			Group: "Malware Intelligence & Client Report", Method: "GET", Path: "/api/tasks/{id}/re/pocs/{pid}/image",
			Summary: "Read the requested image revision", QueryParams: []string{"version=reviewed image_version"},
			ResponseMIME: "image/*", ResponseSchema: map[string]any{"type": "string", "format": "binary"}, ExtraResponses: imageConflict,
		},
		{
			Group: "Malware Intelligence & Client Report", Method: "PATCH", Path: "/api/tasks/{id}/re/pocs/{pid}",
			Summary:        "Update approval for the reviewed image revision",
			RequestSchema:  oaObj(map[string]any{"client_approved": oaBool("Set or revoke approval"), "expected_image_version": oaStr("Reviewed image_version. Empty for legacy images.")}, "client_approved"),
			ResponseSchema: oaObj(map[string]any{"image_version": oaStr("Current revision"), "client_approved": oaBool("Approval state")}), ExtraResponses: imageConflict,
		},
		{
			Group: "Malware Intelligence & Client Report", Method: "DELETE", Path: "/api/tasks/{id}/re/pocs/{pid}",
			Summary: "Delete the reviewed revision only", QueryParams: []string{"version=required for versioned images. Omit only for unversioned legacy images."},
			ResponseSchema: oaObj(map[string]any{"ok": oaBool("Deleted")}, "ok"), ExtraResponses: imageConflict,
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/claims",
			Summary:        "List scoped analytical claims with passage-level evidence links and independent_observation_count",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"claims": oaArr(map[string]any{"type": "object"}, "Recorded IntelClaim rows with independent_observation_count"),
			}, "claims"),
		},
		{
			Group:   "Malware Intelligence & Client Report",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/claims",
			Summary: "Create or update a scoped analytical claim with passage-level supports/contradicts/limits evidence links (returns evidence_ref 'claim:<id>')",
			RequestSchema: oaObj(map[string]any{
				"statement":        oaStr("Concrete claim statement"),
				"subject":          oaStr("Measured entity, metric, or component"),
				"timeframe":        oaStr("Observation timeframe"),
				"scope":            oaStr("Applicability bounds and denominator"),
				"confidence":       oaEnum("Analytic confidence", []string{"high", "moderate", "low", "insufficient"}, "moderate"),
				"rationale":        oaStr("Justification for confidence and unit/denominator check"),
				"revision_trigger": oaStr("Concrete new data that would revise the claim"),
				"category":         oaEnum("Evidence tier", []string{"sample_direct", "external_context", "synthesis"}, "synthesis"),
				"evidence_links":   oaArr(map[string]any{"type": "object"}, "Passage-level links with source_id or internal_ref, locator, origin_kind, relation, excerpt"),
			}, "statement", "subject", "scope", "rationale", "evidence_links"),
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"claim":                         map[string]any{"type": "object"},
				"evidence_ref":                  oaStr("Canonical claim ref", "claim:1"),
				"independent_observation_count": oaInt("Deduplicated independent supporting observation count", 1),
			}, "claim", "evidence_ref"),
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "POST",
			Path:           "/api/tasks/{id}/re/client-report/draft",
			RequestSchema:  oaObj(map[string]any{"title": oaStr("Draft title"), "language": oaStr("Report language"), "save": oaBool("False for preview"), "expected_bundle_hash": reportVersion, "expected_content_hash": reportContent}),
			ExtraResponses: reportConflict,
			Summary:        "Build traceable client report scaffold (artex_draft) plus summary_diagnostics explaining why each finding/fact was accepted or excluded",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"client_report":       map[string]any{"type": "object"},
				"summary_diagnostics": map[string]any{"type": "object"},
			}, "client_report"),
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "POST",
			Path:           "/api/tasks/{id}/re/client-report/citations/render",
			Summary:        "Convert internal refs (fact:N, finding:N, src:N, claim:N) into readable [1], [2] footnotes (style=client for clean source+URL table stripping internal refs, or style=audit for full 5-column traceability table)",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"markdown": oaStr("Rendered Markdown with readable citations"),
				"mapping":  oaArr(map[string]any{"type": "object"}, "Ordered CitationMapEntry list"),
				"audit":    map[string]any{"type": "object"},
			}, "markdown", "audit"),
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "POST",
			Path:           "/api/tasks/{id}/re/client-report/citations/validate",
			Summary:        "Validate post-edit citation links (raw internal tokens, dangling refs, unresolved [N] footnotes, broken claim/source chains)",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"audit": map[string]any{"type": "object"},
			}, "audit"),
		},
		{
			Group:          "Malware Intelligence & Client Report",
			Method:         "GET",
			Path:           "/api/tasks/{id}/re/report-flow",
			Summary:        "Get decoupled Report Flow diagram (independent from Execution Flow) with topology diagnostics and source_changed drift flag",
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"report_flow":        map[string]any{"type": "object"},
				"svg":                oaStr("Rendered 1920x1080 SVG"),
				"topology":           map[string]any{"type": "object"},
				"has_execution_flow": oaBool("Whether Binary Topology has an Execution Flow to seed from"),
				"source_changed":     oaBool("True when Execution Flow changed after Report Flow was seeded"),
			}, "has_execution_flow", "source_changed"),
		},
		{
			Group:   "Malware Intelligence & Client Report",
			Method:  "PUT",
			Path:    "/api/tasks/{id}/re/report-flow",
			Summary: "Save decoupled Report Flow diagram (supports stage.zone swimlanes, auto_branched fork/join DAG layout, stage.substeps, dashed inferred edges, and evidence_refs)",
			RequestSchema: oaObj(map[string]any{
				"title":                     oaStr("Diagram title (English)"),
				"layout":                    oaStr("auto_branched | swimlanes | two_row_zigzag"),
				"summary_bar":               oaStr("Concise bottom summary strip"),
				"stages":                    oaArr(map[string]any{"type": "object"}, "Array of FlowStage objects"),
				"edges":                     oaArr(map[string]any{"type": "object"}, "Array of FlowEdge objects"),
				"capabilities":              oaArr(map[string]any{"type": "object"}, "Optional capabilities strip"),
				"acknowledge_source_change": oaBool("Update drift metadata only. Omit graph fields when acknowledging."),
				"expected_revision":         oaStr("Required for edits. Pass report_flow.revision from GET, or new to create. A stale version returns 409."),
				"expected_execution_hash":   oaStr("Required for acknowledgement. Use current_execution_hash from the drift warning."),
				"graph":                     map[string]any{"type": "object", "description": "Graph with title and stages, or send graph fields at top level."},
			}),
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"report_flow":    map[string]any{"type": "object"},
				"svg":            oaStr("Rendered SVG"),
				"topology":       map[string]any{"type": "object"},
				"source_changed": oaBool("Drift status after save"),
			}, "report_flow", "topology"),
		},
		{
			Group:   "Malware Intelligence & Client Report",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/report-flow/image",
			Summary: "Upload bespoke agent- or analyst-generated Report Flow artwork (hand-crafted 1920x1080 SVG or rendered PNG/JPEG following malware-report-flow skill) directly as assets/report_flow.png|svg",
			RequestSchema: oaObj(map[string]any{
				"expected_revision": oaStr("Required for replacing an existing flow. Pass report_flow.revision in JSON, a multipart field, or the query string."),
				"svg":               oaStr("Bespoke 1920x1080 SVG markup (preferred for crisp technical text & vector icons; validated for safety)"),
				"image_base64":      oaStr("Base64-encoded PNG or JPEG flow diagram (or send multipart/form-data file)"),
				"title":             oaStr("Optional diagram title metadata"),
				"summary_bar":       oaStr("Optional short summary line"),
			}),
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"report_flow":       map[string]any{"type": "object"},
				"is_custom_diagram": oaBool("Always true for uploaded custom artwork"),
				"format":            oaStr("svg | png"),
			}, "report_flow", "is_custom_diagram", "format"),
		},
		{
			Group:   "Malware Intelligence & Client Report",
			Method:  "POST",
			Path:    "/api/tasks/{id}/re/report-flow/seed",
			Summary: "One-way seed Report Flow from current Execution Flow (records source_execution_hash; returns 409 if Report Flow exists unless overwrite=true)",
			RequestSchema: oaObj(map[string]any{
				"expected_revision":       oaStr("Required for overwrite. Use report_flow.revision returned by GET."),
				"expected_execution_hash": oaStr("Optional current_execution_hash from GET to pin the seed source."),
				"overwrite":               oaBool("Explicitly replace existing Report Flow edits (default false)"),
			}),
			ResponseStatus: "200",
			ResponseSchema: oaObj(map[string]any{
				"seeded":      oaBool("True when seeded"),
				"report_flow": map[string]any{"type": "object"},
				"topology":    map[string]any{"type": "object"},
			}, "seeded", "report_flow"),
		},
	}
}

func renderBrainDocsMarkdown() string {
	return `# REartex External Brain, CLI & MCP User Manual

> **Machine-readable endpoints**: ` + "`GET /api/brain/docs?format=json`" + ` · ` + "`GET /api/openapi.json`" + ` · Shipped skill: ` + "`GET /api/skills/re-artex-api/files/SKILL.md`" + `

## 1. Choose Your Interface
1. **MCP Server (Recommended — native typed tool schemas, zero guessing)**:
   Run ` + "`reartex-mcp.exe`" + ` (built from ` + "`./cmd/reartex-mcp`" + `) over stdio with env vars ` + "`ARTEX_URL`" + ` (` + "`http://127.0.0.1:8787`" + `) and ` + "`ARTEX_TOKEN`" + ` (or ` + "`ARTEX_USER`" + ` + ` + "`ARTEX_PASS`" + `).
   All 42 REartex tools (` + "`reartex_handoff`" + `, ` + "`reartex_list_activities`" + `, ` + "`reartex_get_activity`" + `, ` + "`reartex_extract_archive`" + `, ` + "`reartex_record_fact`" + `, ` + "`reartex_set_flow`" + `, ` + "`reartex_get_report_flow`" + `, ` + "`reartex_set_report_flow`" + `, ` + "`reartex_seed_report_flow`" + `, ` + "`reartex_run_solve`" + `, ` + "`reartex_job_start`" + `, ` + "`reartex_annotate`" + `, ` + "`reartex_idb_apply_ops`" + `, ` + "`reartex_idb_session_exec`" + `, ` + "`reartex_idb_sessions`" + `, ` + "`reartex_import_analysis`" + `, ` + "`reartex_record_finding`" + `, ` + "`reartex_prove_goal`" + `, ...) expose full JSON Schemas and resources (` + "`reartex://docs/api`" + `, ` + "`reartex://docs/openapi`" + `, ` + "`reartex://skills/<name>`" + `).
2. **1-Line Stdlib CLI (` + "`scripts/reartex_cli.py`" + `)**:
   Commands: ` + "`docs`" + `, ` + "`tasks`" + `, ` + "`handoff`" + `, ` + "`solver-env`" + `, ` + "`skill`" + `, ` + "`list-activities`" + `, ` + "`get-activity`" + `, ` + "`log-activity`" + `, ` + "`log-fact`" + `, ` + "`log-finding`" + `, ` + "`run-solve`" + `, ` + "`job-start`" + `, ` + "`job-status`" + `, ` + "`job-cancel`" + `, ` + "`job-resume`" + `, ` + "`get-flow`" + `, ` + "`set-flow`" + `, ` + "`annotate`" + `, ` + "`import-analysis`" + `, ` + "`update-intent`" + `.
3. **Raw HTTP API**:
   Authenticate via ` + "`POST /api/auth/login`" + ` with ` + "`{\"username\":\"...\",\"password\":\"...\"}`" + `, then pass ` + "`Authorization: Bearer <token>`" + `.

## 2. Standard RE Workflow (8 Steps)
1. **Resume / Orient**: ` + "`GET /api/tasks/{id}/brain/handoff?format=markdown`" + ` (or JSON) — 1 call returns pinned open goals, active intents, latest ` + "`math_model`" + `/` + "`dead_end`" + ` facts, findings (with ` + "`finding_id`" + ` & ` + "`evidence_ref`" + `), artifacts, symbol counts, annotations, flow summary, solver jobs, ` + "`solver_env`" + `, and skill list.
   - To inspect the exact original output (` + "`detail`" + `, ` + "`metadata`" + `, ` + "`execution_origin`" + `) of any prior ` + "`provenance_activity_id`" + `, call ` + "`reartex_get_activity`" + ` (or ` + "`GET /api/tasks/{id}/brain/activity/{aid}`" + `) — strictly read-only, creates no new activity.
2. **Load Matching Skills**: ` + "`GET /api/skills/re-methodology/files/SKILL.md`" + ` (and ` + "`re-solvers-and-crypto`" + `, ` + "`re-vm-and-bytecode`" + `, ` + "`re-packers-and-obfuscation`" + ` as needed). List/read bundled reference files via ` + "`GET /api/skills/<name>/files`" + `, ` + "`GET /api/skills/<name>/files/references/z3-example.md`" + `, or MCP ` + "`reartex_get_skill(name=\"re-solvers-and-crypto\", file=\"references/z3-example.md\")`" + `.
3. **Open an Intent**: ` + "`POST /api/tasks/{id}/brain/intents`" + ` (` + "`state: \"running\"`" + `). When finished or blocked, ` + "`PATCH /api/tasks/{id}/brain/intents/{iid}`" + ` with ` + "`done`" + ` or ` + "`blocked`" + ` + ` + "`blocked_reason`" + `.
   - Record one question per intent. Link its results as they become available. For a follow-up, set **parent_ids** to the fact **id** or **finding_node_id** values that prompted it. Do not use finding_id, intent IDs or the most recent result by default.
   - Use **parent_ids: []** for an independent question from Start. Omitting the field also starts a branch and may return a warning when evidence exists. A 201 response means the intent was created.
4. **Analyze, Unpack & Verify on Backend**:
   - Inspect artifacts/bytes/strings/symbols/xrefs via ` + "`GET /api/tasks/{id}/re/artifacts/...`" + ` or run static providers (` + "`die`" + `, ` + "`ida`" + `, ` + "`kuna`" + `, ` + "`ghidra`" + `, ` + "`rizin`" + `, ` + "`jadx`" + `, ` + "`dnspy`" + `, ` + "`llvm-objdump`" + `) via ` + "`POST .../analyze`" + `.
   - Clean up IDA databases interactively via ` + "`POST /api/tasks/{id}/re/artifacts/{aid}/idb/mutate`" + ` (supports ` + "`define_type`" + `, ` + "`rename_lvar`" + `/` + "`retype_lvar`" + `, and ` + "`set_num_format`" + ` with ` + "`hex`" + ` or IDA M-key ` + "`enum:<Name>`" + `) or targeted ` + "`POST .../idb/session/exec`" + ` over the persistent headless ` + "`idalib`" + ` session pool (100% audited in Sessions; inspect/release via ` + "`GET/DELETE /api/tasks/{id}/re/idb/sessions`" + `). Malware tasks default to ` + "`network_policy: \"restricted\"`" + ` (adjustable via ` + "`PATCH /api/tasks/{id}`" + `).
   - After statically unpacking/decrypting a packed executable, do not stop at raw decrypted bytes with a wiped ` + "`.idata`" + `: reconstruct a **complete, handoff-ready** unpacked binary (` + "`re-packers-and-obfuscation`" + ` §2C.1 — restore OEP, rebuild valid Import Directory/IAT + ` + "`IMAGE_IMPORT_BY_NAME`" + `, and patch verified packer-redirected indirect ` + "`call`" + `/` + "`jmp`" + ` API wrappers back to real IAT slots with an auditable patch note and zero fabrication) and register it as a child artifact (either via ` + "`ARTEX_EXTRACT_DIR`" + ` inside ` + "`/re/solve`" + ` or ` + "`POST /api/re/artifacts/upload?task_id={id}&role=extracted&parent_artifact_id={aid}&provenance=static_unpack`" + `), then run an integrated analyzer (` + "`ida`" + `/` + "`ghidra`" + `/` + "`rizin`" + `/` + "`jadx`" + `/` + "`llvm-objdump`" + `) on that unpacked child artifact so Byte viewer, Functions & annotations, Call Map (` + "`API / Import`" + `), and report PoCs work on cleanly resolved code/data. Mark genuinely unrecoverable imports explicitly as ` + "`partial_unpack`" + `.
   - When importing external static analysis via ` + "`POST .../import`" + ` (isolated to this task by default; ` + "`va`" + `/` + "`from_va`" + `/` + "`to_va`" + ` accept hex strings or ` + "`uint64`" + `), always include caller->callee ` + "`xrefs[]`" + `, function byte ` + "`size`" + `, and ` + "`disasm`" + `/` + "`pseudocode`" + ` when available, and check the returned ` + "`warnings`" + ` array.
   - Run critical verification / solver scripts on backend via ` + "`POST /api/tasks/{id}/re/solve`" + ` (may return HTTP 202) or ` + "`POST /api/tasks/{id}/re/solve/jobs`" + ` (async, script-managed checkpoints) to record ` + "`backend_executed`" + ` provenance + ` + "`activity_id`" + `.
   - Checkpoint verified milestones incrementally onto REartex (after unpacking, after each solved/verified stage) rather than holding all state locally until the end.
5. **Annotate Coordinates**: ` + "`POST /api/tasks/{id}/re/annotations`" + ` (` + "`va`" + ` accepts hex string or ` + "`uint64`" + `; returns ` + "`id`" + ` for ` + "`annotation:<id>`" + `).
6. **Record Structured Facts** (append-only): ` + "`POST /api/tasks/{id}/brain/facts`" + `
   - Always pass ` + "`activity_id`" + ` from ` + "`/re/solve`" + ` or ` + "`/analyze`" + ` for ` + "`backend_executed`" + ` tier.
   - For ` + "`fact_type=\"math_model\"`" + `, include machine-readable ` + "`structured`" + ` JSON + ` + "`model_ref`" + `.
   - For ` + "`fact_type=\"dead_end\"`" + `, include machine-readable ` + "`scope`" + ` JSON with exact tested bounds/variants (never attribute wider local bounds to a narrower backend ` + "`activity_id`" + `).
7. **Publish Detailed Execution Flow (` + "`?strict=1`" + `)**: ` + "`PUT /api/tasks/{id}/re/flow?strict=1`" + ` (or ` + "`reartex_cli.py set-flow`" + ` / MCP ` + "`reartex_set_flow`" + `).
   - Give each distinct verified mechanism its own stage (` + "`step`" + `, ` + "`phase`" + `, ` + "`title`" + `, ` + "`kind`" + `, ` + "`action`" + `, ` + "`technique`" + `, ` + "`details[]`" + `, ` + "`artifact_id`" + `, ` + "`va`" + `, ` + "`symbol_name`" + `, ` + "`evidence_refs`" + `) plus top-level ` + "`summary_bar`" + `. Every edge ` + "`from`" + `/` + "`to`" + ` MUST reference a declared stage ` + "`id`" + `.
   - Always inspect the returned ` + "`warnings`" + ` array.
8. **Log Findings & Close Honestly**:
   - ` + "`POST /api/tasks/{id}/brain/findings`" + ` (` + "`vulnclass: \"reverse_engineering\"`" + `) returns ` + "`finding_id`" + `, ` + "`finding_node_id`" + `, and ` + "`evidence_ref`" + ` (` + "`finding:<finding_id>`" + `).
   - Call ` + "`POST /api/tasks/{id}/brain/goals/{gid}/prove`" + ` ONLY when checker/deliverable proof requirements are satisfied; otherwise leave the goal ` + "`open`" + ` with verified boundary facts and concrete reopen conditions.

## 3. Canonical Enums & Schemas (Zero-Guess Cheat Sheet)

### Address Formatting (` + "`FlexVA`" + `)
All RE endpoints (` + "`/import`" + `, ` + "`/annotations`" + `, ` + "`/flow`" + `, ` + "`/findings`" + ` ` + "`artifact_bindings`" + `) accept **both** hex/decimal strings (` + "`\"0x140002FA0\"`" + `) and JSON unsigned integers (` + "`5368721312`" + `).

### Evidence Reference Syntax (` + "`evidence_refs`" + `)
- ` + "`fact:<node_id>`" + ` (returned as ` + "`evidence_ref`" + ` by ` + "`POST /brain/facts`" + `)
- ` + "`finding:<finding_id>`" + ` (returned as ` + "`evidence_ref`" + ` by ` + "`POST /brain/findings`" + ` and in ` + "`handoff.findings[].evidence_ref`" + `)
- ` + "`annotation:<id>`" + ` (from ` + "`POST /re/annotations`" + `)
- ` + "`activity:<id>`" + ` (from ` + "`/re/solve`" + `, ` + "`/re/solve/jobs`" + `, ` + "`/analyze`" + `)
- ` + "`poc:<id>`" + `, ` + "`analysis:<id>`" + `
- ` + "`src:<id>`" + ` (from ` + "`POST /re/sources`" + `), ` + "`claim:<id>`" + ` (from ` + "`POST /re/claims`" + `)

### Malware Intelligence & Client Report Workflow
- Load ` + "`malware-report`" + ` skill (Vietnamese, 3 modes: ` + "`Sample Analysis`" + `, ` + "`Research Translation`" + `, ` + "`Campaign Intelligence`" + `) and on-demand references (` + "`references/writing.md`" + `, ` + "`references/research-translation.md`" + `, ` + "`references/coverage.md`" + `, ` + "`references/artifact-evidence.md`" + `, ` + "`references/evidence-and-delivery.md`" + `) via ` + "`GET /api/skills/malware-report/files/...`" + `. For multi-source OSINT/TI and TI <-> RE cross-validation (when ` + "`network_policy=\"restricted\"`" + `), load the peer skill ` + "`threat-intelligence`" + ` (` + "`references/source-evaluation.md`" + `, ` + "`references/intelligence-synthesis.md`" + `).
- Report illustrations require title and a same-task evidence_ref. MCP tools reartex_render_snippet and reartex_render_world_map accept task_id plus the figure fields. Excerpts must occur verbatim in the record (for src or claim, in an evidence link excerpt). Use POST /api/tasks/{id}/re/pocs/capture with mode=snippet, language and verbatim snippet. Use POST /api/tasks/{id}/re/pocs/world-map with primary (ISO-2 array), primary_label and optionally secondary plus secondary_label. Review the result against the cited source before approving.
- Keep traceability in DB (` + "`POST /api/tasks/{id}/re/sources`" + `, ` + "`POST /api/tasks/{id}/re/claims`" + `, no source-level blanket ` + "`verified`" + ` flag) and out of default client prose. Inspect each retained image (including reused ones) against its paragraph and review rendered Word pages before delivery; report any unchecked items in the handoff.
- GET /api/tasks/{id}/re/ti-lookups returns ti_lookups. POST /api/tasks/{id}/re/ti-lookup accepts an optional request_id per task for retries of the same input. Changing the body with the same key returns HTTP 409. Only persisted=true with a positive ID confirms a history entry. Retain transient results on persist_error.
- Send the preview's approved_assets as expected_asset_hashes on first save.
- A normal report write without version hashes creates only. Before editing, read GET /api/tasks/{id}/re/client-report. Send the saved bundle_hash as expected_bundle_hash on PUT or on draft generation with save=true. On HTTP 409 keep local edits and reconcile with the current report. An explicit force overwrites text only. Changed assets require separate review and reapprove_assets. Do not auto-retry either confirmation.
- For image approval send the reviewed image_version as expected_image_version on PATCH /api/tasks/{id}/re/pocs/{pid}. Use ?version= on preview and deletion with the same token. Only legacy images allow deletion without a version. Reload and review on HTTP 409.
- Treat ` + "`POST /api/tasks/{id}/re/client-report/draft`" + ` (` + "`artex_draft`" + `) strictly as a traceable scaffold (inspect ` + "`summary_diagnostics`" + ` for Overview inclusion/exclusion reasons).
- Optionally call ` + "`POST /api/tasks/{id}/re/client-report/citations/render`" + ` (` + "`style: \"client\"`" + ` for clean source + URL table, ` + "`style: \"audit\"`" + ` for 5-column internal traceability) and ` + "`POST /api/tasks/{id}/re/client-report/citations/validate`" + ` when citations are used. Final DOCX/ZIP exports default to ` + "`citation_style=client`" + ` for any unrendered raw tokens (pass ` + "`?citation_style=audit`" + ` for internal trace output) and fail closed with HTTP 422 on broken citations (` + "`strict_citations=0`" + ` cannot bypass final checks; use ` + "`?mode=draft`" + ` for WIP exports).

### Canonical Execution Flow Schema (` + "`PUT /api/tasks/{id}/re/flow?strict=1`" + `)
- **Stage ` + "`kind`" + `**: ` + "`entry`" + ` | ` + "`stage`" + ` | ` + "`decision`" + ` | ` + "`hook`" + ` | ` + "`transform`" + ` | ` + "`data`" + ` | ` + "`real`" + ` | ` + "`decoy`" + ` | ` + "`sink`" + `
- **Edge ` + "`kind`" + `**: ` + "`flow`" + ` | ` + "`branch_real`" + ` | ` + "`decoy`" + ` | ` + "`hook`" + ` | ` + "`data_mutate`" + ` | ` + "`unpack`" + ` | ` + "`ipc`" + `
- **Status**: ` + "`confirmed`" + ` (solid arrow; requires verified ` + "`evidence_refs`" + ` under ` + "`?strict=1`" + `) | ` + "`inferred`" + ` (dashed arrow)
- **Layout**: ` + "`two_row_zigzag`" + ` (default) | ` + "`main_chain_branch`" + ` | ` + "`three_lanes`" + `

` + "```json\n" + canonicalFlowExampleJSON + "\n```" + `

### Canonical Fact & Intent Enums
- **Fact ` + "`fact_type`" + `**: ` + "`observation`" + ` | ` + "`math_model`" + ` | ` + "`dead_end`" + ` | ` + "`hypothesis`" + ` | ` + "`milestone`" + `
- **Fact ` + "`source`" + `**: ` + "`tool_output`" + ` | ` + "`operator_input`" + ` | ` + "`inference`" + ` | ` + "`target_response`" + `
- **Fact ` + "`confidence`" + `**: ` + "`observed`" + ` | ` + "`derived`" + ` | ` + "`inferred`" + `
- **Intent ` + "`state`" + `**: ` + "`open`" + ` | ` + "`running`" + ` | ` + "`done`" + ` | ` + "`blocked`" + ` | ` + "`exhausted`" + `
- **Goal ` + "`keep_paused`" + `**: Pass ` + "`\"keep_paused\": true`" + ` (or ` + "`?keep_paused=1`" + `) on ` + "`POST/PATCH /api/tasks/{id}/goals`" + ` to keep external-only tasks paused without reviving internal workers.
`
}

func buildBrainOpenAPISpec() map[string]any {
	paths := map[string]any{}
	for _, ep := range brainAPICatalog() {
		methodKey := strings.ToLower(ep.Method)
		pathItem, ok := paths[ep.Path].(map[string]any)
		if !ok {
			pathItem = map[string]any{}
			paths[ep.Path] = pathItem
		}

		respCode := ep.ResponseStatus
		if respCode == "" {
			if ep.Method == http.MethodPost {
				respCode = "201"
			} else {
				respCode = "200"
			}
		}
		respMIME := ep.ResponseMIME
		if respMIME == "" {
			respMIME = "application/json"
		}
		respDesc := "OK"
		if respCode == "201" {
			respDesc = "Created"
		}
		respSchema := ep.ResponseSchema
		if respSchema == nil {
			respSchema = map[string]any{"type": "object"}
		}
		responses := map[string]any{
			respCode: map[string]any{
				"description": respDesc,
				"content": map[string]any{
					respMIME: map[string]any{
						"schema": respSchema,
					},
				},
			},
			"401": map[string]any{
				"description": "Unauthorized — missing or expired bearer token",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": oaObj(map[string]any{"error": oaStr("Error message")}, "error"),
					},
				},
			},
		}
		if ep.Method == http.MethodPost || ep.Method == http.MethodPut || ep.Method == http.MethodPatch {
			responses["400"] = map[string]any{
				"description": "Bad Request",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": oaObj(map[string]any{"error": oaStr("Validation error")}, "error"),
					},
				},
			}
		}
		for code, desc := range ep.ExtraResponses {
			responses[code] = map[string]any{
				"description": desc,
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": oaObj(map[string]any{"error": oaStr("Error message")}, "error"),
					},
				},
			}
		}

		op := map[string]any{
			"tags":      []string{ep.Group},
			"summary":   ep.Summary,
			"responses": responses,
		}
		if ep.Notes != "" {
			op["description"] = ep.Notes
		}

		var params []map[string]any
		for _, seg := range strings.Split(ep.Path, "/") {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
				name := strings.TrimSuffix(strings.TrimPrefix(seg, "{"), "}")
				params = append(params, map[string]any{
					"name":     name,
					"in":       "path",
					"required": true,
					"schema":   map[string]any{"type": "string"},
				})
			}
		}
		for _, qp := range ep.QueryParams {
			qName := qp
			if idx := strings.Index(qp, "="); idx > 0 {
				qName = qp[:idx]
			}
			params = append(params, map[string]any{
				"name":        qName,
				"in":          "query",
				"required":    false,
				"description": qp,
				"schema":      map[string]any{"type": "string"},
			})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		if ep.RequestSchema != nil {
			media := map[string]any{"schema": ep.RequestSchema}
			if ep.RequestExample != nil {
				media["example"] = ep.RequestExample
			}
			op["requestBody"] = map[string]any{
				"required": true,
				"content": map[string]any{
					"application/json": media,
				},
			}
		}
		pathItem[methodKey] = op
	}

	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "REartex External Brain & RE API",
			"version":     "1.6.2",
			"description": "Authenticated HTTP API for external AI brains, CLI helpers (scripts/reartex_cli.py), and the REartex MCP server (cmd/reartex-mcp).",
		},
		"security": []map[string]any{{"bearerAuth": []string{}}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT",
					"description":  "Obtain via POST /api/auth/login",
				},
			},
		},
		"paths": paths,
	}
}

func (s *Server) registerBrainDocsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/brain/docs", s.brainDocs)
	mux.HandleFunc("GET /api/re/docs", s.brainDocs)
	mux.HandleFunc("GET /api/openapi.json", s.brainOpenAPI)
}

func (s *Server) brainDocs(w http.ResponseWriter, r *http.Request) {
	fmtParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if fmtParam == "json" {
		writeJSON(w, http.StatusOK, map[string]any{
			"title":       "REartex External Brain, CLI & MCP User Manual",
			"docs_url":    "/api/brain/docs",
			"openapi_url": "/api/openapi.json",
			"skill_url":   "/api/skills/re-artex-api/files/SKILL.md",
			"mcp_binary":  "reartex-mcp (cmd/reartex-mcp)",
			"cli_helper":  "scripts/reartex_cli.py",
			"enums": map[string]any{
				"flow_stage_kind": []string{"entry", "stage", "decision", "hook", "transform", "data", "real", "decoy", "sink"},
				"flow_edge_kind":  []string{"flow", "branch_real", "decoy", "hook", "data_mutate", "unpack", "ipc"},
				"flow_status":     []string{"confirmed", "inferred"},
				"flow_layout":     []string{"two_row_zigzag", "main_chain_branch", "three_lanes"},
				"fact_type":       []string{"observation", "math_model", "dead_end", "hypothesis", "milestone"},
				"fact_source":     []string{"tool_output", "operator_input", "inference", "target_response"},
				"fact_confidence": []string{"observed", "derived", "inferred"},
				"intent_state":    []string{"open", "running", "done", "blocked", "exhausted"},
				"evidence_ref":    []string{"fact:<id>", "finding:<finding_id>", "annotation:<id>", "activity:<id>", "poc:<id>", "analysis:<id>"},
			},
			"flow_example": flowExampleMap(),
			"endpoints":    brainAPICatalog(),
		})
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(renderBrainDocsMarkdown()))
}

func (s *Server) brainOpenAPI(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, buildBrainOpenAPISpec())
}
