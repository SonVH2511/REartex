package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func enumProp(desc string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func objSchema(props map[string]any, required ...string) map[string]any {
	sc := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		sc["required"] = required
	}
	return sc
}

func argStr(args map[string]any, k string) string {
	v, ok := args[k]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func argInt64(args map[string]any, k string) int64 {
	v, ok := args[k]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}

func argBool(args map[string]any, k string, def bool) bool {
	v, ok := args[k]
	if !ok || v == nil {
		return def
	}
	if b, ok := v.(bool); ok {
		return b
	}
	if s, ok := v.(string); ok {
		low := strings.ToLower(strings.TrimSpace(s))
		if low == "true" || low == "1" {
			return true
		}
		if low == "false" || low == "0" {
			return false
		}
	}
	return def
}

func (s *MCPServer) callAPI(ctx context.Context, method, path string, payload any, timeout time.Duration) (string, bool) {
	status, raw, err := s.client.Do(ctx, method, path, payload, timeout)
	if err != nil {
		return fmt.Sprintf("REartex request error (%s %s): %v", method, path, err), true
	}
	if status >= 400 {
		return fmt.Sprintf("HTTP %d %s %s: %s", status, method, path, strings.TrimSpace(string(raw))), true
	}
	return string(raw), false
}

func omitInlineSVG(raw string) string {
	var parsed map[string]any
	if json.Unmarshal([]byte(raw), &parsed) != nil {
		return raw
	}
	if svg, ok := parsed["svg"].(string); ok && len(svg) > 0 {
		parsed["svg"] = fmt.Sprintf("<svg omitted: %d bytes>", len(svg))
		if out, err := json.MarshalIndent(parsed, "", "  "); err == nil {
			return string(out)
		}
	}
	return raw
}

func (s *MCPServer) registerTools() {
	s.registerReportIllustrations()
	// 1. Docs & Discovery
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_docs",
			Description: "Fetch the REartex External Brain & RE API User Manual (Markdown, JSON catalog, or OpenAPI 3.1.0 spec).",
			InputSchema: objSchema(map[string]any{
				"format": enumProp("Output format (default: markdown)", "markdown", "json", "openapi"),
			}),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			switch strings.ToLower(argStr(args, "format")) {
			case "openapi":
				return s.callAPI(ctx, http.MethodGet, "/api/openapi.json", nil, 20*time.Second)
			case "json":
				return s.callAPI(ctx, http.MethodGet, "/api/brain/docs?format=json", nil, 20*time.Second)
			default:
				return s.callAPI(ctx, http.MethodGet, "/api/brain/docs", nil, 20*time.Second)
			}
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_list_tasks",
			Description: "List all REartex tasks (id, name, domain, status, paused, goal).",
			InputSchema: objSchema(map[string]any{}),
		},
		Handler: func(ctx context.Context, _ map[string]any) (string, bool) {
			return s.callAPI(ctx, http.MethodGet, "/api/tasks", nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_handoff",
			Description: "Fetch the 1-call SVG-free task handoff snapshot (pinned open goals, active intents, origin, latest math_models, milestones & dead_ends, findings with finding_id+evidence_ref, artifacts, symbols, annotations, flow summary, solver_jobs, solver_env, skills). Always call this first when starting or resuming a task.",
			InputSchema: objSchema(map[string]any{
				"task_id":           intProp("REartex task ID"),
				"format":            enumProp("Output format (default: json)", "json", "markdown"),
				"goals_limit":       intProp("Optional max goals per page (default 100)"),
				"before_goal_id":    intProp("Optional pagination cursor for older goals"),
				"intents_limit":     intProp("Optional max intents per page (default 200)"),
				"before_intent_id":  intProp("Optional pagination cursor for older intents"),
				"facts_limit":       intProp("Optional max facts per page (default 200)"),
				"before_fact_id":    intProp("Optional pagination cursor for older facts"),
				"findings_limit":    intProp("Optional max findings per page (default 200)"),
				"before_finding_id": intProp("Optional pagination cursor for older findings"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required and must be > 0", true
			}
			q := url.Values{}
			if f := argStr(args, "format"); f != "" {
				q.Set("format", f)
			}
			for _, k := range []string{"goals_limit", "before_goal_id", "intents_limit", "before_intent_id", "facts_limit", "before_fact_id", "findings_limit", "before_finding_id"} {
				if v := argInt64(args, k); v > 0 {
					q.Set(k, strconv.FormatInt(v, 10))
				}
			}
			path := fmt.Sprintf("/api/tasks/%d/brain/handoff", tid)
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return s.callAPI(ctx, http.MethodGet, path, nil, 30*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_list_skills",
			Description: "List all shipped REartex skills (e.g. re-artex-api, re-methodology, re-solvers-and-crypto, re-vm-and-bytecode, re-packers-and-obfuscation).",
			InputSchema: objSchema(map[string]any{}),
		},
		Handler: func(ctx context.Context, _ map[string]any) (string, bool) {
			return s.callAPI(ctx, http.MethodGet, "/api/skills", nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_get_skill",
			Description: "Read a shipped REartex skill markdown/reference file (default: SKILL.md).",
			InputSchema: objSchema(map[string]any{
				"name": strProp("Skill directory name, e.g. 're-methodology', 're-solvers-and-crypto', 're-artex-api'"),
				"file": strProp("Relative file inside the skill directory (default: SKILL.md)"),
			}, "name"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			name := argStr(args, "name")
			if name == "" {
				return "name is required", true
			}
			fp := argStr(args, "file")
			if fp == "" {
				fp = "SKILL.md"
			}
			path := fmt.Sprintf("/api/skills/%s/files/%s", url.PathEscape(name), fp)
			txt, isErr := s.callAPI(ctx, http.MethodGet, path, nil, 20*time.Second)
			if isErr {
				return txt, true
			}
			var env struct {
				Content string `json:"content"`
			}
			if json.Unmarshal([]byte(txt), &env) == nil && env.Content != "" {
				return env.Content, false
			}
			return txt, false
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_solver_env",
			Description: "Inspect truthfully probed Python packages (z3, unicorn, capstone, keystone, triton, pyvex, angr, lief, pefile, pyelftools, sympy, gmpy2, etc.), alternate runtimes (sage, wsl_python), and isolation mode on the REartex backend.",
			InputSchema: objSchema(map[string]any{
				"task_id": intProp("REartex task ID"),
				"refresh": boolProp("Force re-probe instead of cached result"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			path := fmt.Sprintf("/api/tasks/%d/re/solver-env", tid)
			if argBool(args, "refresh", false) {
				path += "?refresh=1"
			}
			return s.callAPI(ctx, http.MethodGet, path, nil, 20*time.Second)
		},
	})

	// 2. Goals, Intents & Activities
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_create_intent",
			Description: "Record one question per intent (default state='running'). Attach its results to this intent. Open a separate intent when the question changes.",
			InputSchema: objSchema(map[string]any{
				"task_id":    intProp("REartex task ID"),
				"summary":    strProp("Concise intent summary (what phase/question this intent investigates)"),
				"rationale":  strProp("Why this investigation step matters"),
				"priority":   intProp("Priority 1-10 (default 5)"),
				"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "For a follow-up, list the supporting fact id or finding_node_id values from this task, never finding_id or intent IDs. Use [] for an independent branch from Start. Omission defaults to Start and may return a warning."},
				"state":      enumProp("Initial state (default: running)", "open", "running", "done", "blocked"),
				"worker":     strProp("Worker label (default: external-brain)"),
			}, "task_id", "summary"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"summary":   argStr(args, "summary"),
				"rationale": argStr(args, "rationale"),
				"state":     argStr(args, "state"),
				"worker":    argStr(args, "worker"),
			}
			if p := argInt64(args, "priority"); p > 0 {
				payload["priority"] = p
			}
			if pids, ok := args["parent_ids"]; ok && pids != nil {
				payload["parent_ids"] = pids
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/brain/intents", tid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_update_intent",
			Description: "Update an existing intent's state (open|running|done|blocked|exhausted) and optional summary / blocked_reason.",
			InputSchema: objSchema(map[string]any{
				"task_id":        intProp("REartex task ID"),
				"intent_id":      intProp("Intent node ID"),
				"state":          enumProp("Target intent state", "open", "running", "done", "blocked", "exhausted"),
				"summary":        strProp("Optional completion or status summary"),
				"blocked_reason": strProp("Optional blocker explanation when state='blocked'"),
				"worker":         strProp("Worker label (default: external-brain)"),
			}, "task_id", "intent_id", "state"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, iid := argInt64(args, "task_id"), argInt64(args, "intent_id")
			if tid <= 0 || iid <= 0 {
				return "task_id and intent_id are required", true
			}
			payload := map[string]any{
				"state":          argStr(args, "state"),
				"summary":        argStr(args, "summary"),
				"blocked_reason": argStr(args, "blocked_reason"),
				"worker":         argStr(args, "worker"),
			}
			return s.callAPI(ctx, http.MethodPatch, fmt.Sprintf("/api/tasks/%d/brain/intents/%d", tid, iid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_list_activities",
			Description: "List recorded task activities (read-only; creates no new activity). Filter optionally by intent_id, after sequence, and limit.",
			InputSchema: objSchema(map[string]any{
				"task_id":   intProp("REartex task ID"),
				"intent_id": intProp("Optional intent node ID filter"),
				"after":     intProp("Optional activity ID/sequence lower bound"),
				"limit":     intProp("Max activities to return (default 50, max 200)"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			q := url.Values{}
			if v := argInt64(args, "intent_id"); v > 0 {
				q.Set("intent_id", strconv.FormatInt(v, 10))
			}
			if v := argInt64(args, "after"); v > 0 {
				q.Set("after", strconv.FormatInt(v, 10))
			}
			if v := argInt64(args, "limit"); v > 0 {
				q.Set("limit", strconv.FormatInt(v, 10))
			}
			path := fmt.Sprintf("/api/tasks/%d/brain/activity", tid)
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return s.callAPI(ctx, http.MethodGet, path, nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_get_activity",
			Description: "Read one original activity by task_id and activity_id (returns full detail/stdout/stderr, summary, metadata, tool_use_id, and execution_origin; strictly read-only, creates no new activity).",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"activity_id": intProp("Activity ID to inspect (e.g. provenance_activity_id from handoff)"),
			}, "task_id", "activity_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "activity_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and activity_id are required", true
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/brain/activity/%d", tid, aid), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_log_activity",
			Description: "Emit an external_reported activity record (use reartex_run_solve instead when you need backend_executed provenance).",
			InputSchema: objSchema(map[string]any{
				"task_id":   intProp("REartex task ID"),
				"intent_id": intProp("Optional intent node ID"),
				"kind":      enumProp("Activity kind (default: tool_result)", "tool_result", "text", "round"),
				"tool":      strProp("Tool name"),
				"summary":   strProp("Concise activity summary"),
				"detail":    strProp("Detailed output or notes"),
				"is_error":  boolProp("True if the step errored"),
				"worker":    strProp("Worker label (default: external-brain)"),
			}, "task_id", "summary"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"intent_id": argInt64(args, "intent_id"),
				"kind":      argStr(args, "kind"),
				"tool":      argStr(args, "tool"),
				"summary":   argStr(args, "summary"),
				"detail":    argStr(args, "detail"),
				"is_error":  argBool(args, "is_error", false),
				"worker":    argStr(args, "worker"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/brain/activity", tid), payload, 20*time.Second)
		},
	})

	// 3. Facts, Findings & Goals
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_record_fact",
			Description: "Record an observation, structured math_model, milestone (verified refutation or stage milestone), scoped dead_end (bounded negative result), or hypothesis. Cite a completed activity_id from reartex_run_solve/reartex_run_provider for backend_executed provenance. Provide structured+model_ref for math_model and scope for dead_end or bounded milestone refutations.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"intent_id":   intProp("Intent node ID this fact belongs to"),
				"fact_type":   enumProp("Fact classification (default: observation)", "observation", "math_model", "dead_end", "hypothesis", "milestone"),
				"source":      enumProp("Evidence source (default: tool_output)", "tool_output", "operator_input", "inference", "target_response"),
				"confidence":  enumProp("Confidence level (default: observed)", "observed", "derived", "inferred"),
				"activity_id":            intProp("Backend tool_result activity_id from reartex_run_solve or reartex_run_provider"),
				"provenance_activity_id": intProp("Optional alias of activity_id matching handoff provenance_activity_id output"),
				"summary":     strProp("Concise factual summary"),
				"detail":      strProp("Optional extended technical detail"),
				"evidence":    strProp("Optional verbatim tool output lines"),
				"model_ref":   strProp("Optional versioned identifier for math_model (e.g. 'checker_v1')"),
				"structured":  map[string]any{"type": "object", "description": "Machine-readable JSON object for math_model (params, equations, test_vectors, mutation_checks)"},
				"scope":       map[string]any{"type": "object", "description": "Machine-readable JSON object for dead_end or milestone refutations (exact tested bounds, variants, prediction/observation, reopen_conditions)"},
				"worker":      strProp("Worker label (default: external-brain)"),
			}, "task_id", "summary"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"intent_id":              argInt64(args, "intent_id"),
				"fact_type":              argStr(args, "fact_type"),
				"source":                 argStr(args, "source"),
				"confidence":             argStr(args, "confidence"),
				"activity_id":            argInt64(args, "activity_id"),
				"provenance_activity_id": argInt64(args, "provenance_activity_id"),
				"summary":                argStr(args, "summary"),
				"detail":                 argStr(args, "detail"),
				"evidence":               argStr(args, "evidence"),
				"model_ref":              argStr(args, "model_ref"),
				"worker":                 argStr(args, "worker"),
			}
			if st, ok := args["structured"]; ok && st != nil {
				payload["structured"] = st
			}
			if sc, ok := args["scope"]; ok && sc != nil {
				payload["scope"] = sc
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/brain/facts", tid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_record_finding",
			Description: "Record an intermediate or final verified finding (returns finding_id, finding_node_id, and evidence_ref 'finding:<finding_id>').",
			InputSchema: objSchema(map[string]any{
				"task_id":   intProp("REartex task ID"),
				"intent_id": intProp("Optional intent node ID"),
				"vulnclass": strProp("Finding category (default: reverse_engineering)"),
				"severity":  enumProp("Severity level (default: info)", "info", "low", "medium", "high", "critical"),
				"name":      strProp("Descriptive finding title (>=4 chars)"),
				"summary":   strProp("Technical summary (>=8 chars)"),
				"evidence":  strProp("Supporting evidence / coordinates / proof"),
				"artifact_bindings": map[string]any{
					"type":        "array",
					"description": "Optional coordinate bindings linking finding to artifact VAs/symbols",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"artifact_id": intProp("Artifact ID"),
							"role":        strProp("proof | supporting | unpatched_baseline | patched_target"),
							"symbol_name": strProp("Optional symbol name"),
							"va":          strProp("Virtual address (hex string '0x...' or uint64)"),
							"rva":         strProp("Optional RVA"),
							"file_offset": strProp("Optional file offset"),
							"excerpt":     strProp("Optional code/hex excerpt"),
							"note":        strProp("Optional note"),
						},
					},
				},
				"worker": strProp("Worker label (default: external-brain)"),
			}, "task_id", "name", "summary"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			vc := argStr(args, "vulnclass")
			if vc == "" {
				vc = "reverse_engineering"
			}
			sev := argStr(args, "severity")
			if sev == "" {
				sev = "info"
			}
			payload := map[string]any{
				"intent_id": argInt64(args, "intent_id"),
				"vulnclass": vc,
				"severity":  sev,
				"name":      argStr(args, "name"),
				"summary":   argStr(args, "summary"),
				"evidence":  argStr(args, "evidence"),
				"worker":    argStr(args, "worker"),
			}
			if ab, ok := args["artifact_bindings"]; ok && ab != nil {
				payload["artifact_bindings"] = ab
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/brain/findings", tid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_prove_goal",
			Description: "Mark a task goal met using a verified fact/finding node ID (checker goals enforce backend_executed, non-error tool_result evidence).",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"goal_id":     intProp("Goal node ID"),
				"evidence_id": intProp("Verified fact or finding node ID"),
				"reason":      strProp("Concise proof justification"),
				"worker":      strProp("Worker label (default: external-brain)"),
			}, "task_id", "goal_id", "evidence_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, gid := argInt64(args, "task_id"), argInt64(args, "goal_id")
			if tid <= 0 || gid <= 0 {
				return "task_id and goal_id are required", true
			}
			payload := map[string]any{
				"evidence_id": argInt64(args, "evidence_id"),
				"reason":      argStr(args, "reason"),
				"worker":      argStr(args, "worker"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/brain/goals/%d/prove", tid, gid), payload, 20*time.Second)
		},
	})

	// 4. Backend Python Solver & Async Checkpointed Jobs
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_run_solve",
			Description: "Execute a Python script on the REartex backend with automatic background promotion (earns backend_executed provenance + activity_id). Fast scripts finishing within wait_seconds (default 30s) return HTTP 200 stdout/stderr/extracted_artifacts directly; longer scripts are NOT killed — they auto-promote to a live background checkpointed job (HTTP 202 + job_id, running up to timeout_seconds default 600s / max 3600s) that you can poll via reartex_job_status or stop via reartex_job_cancel. Shares exclusive checkpoint_key lock with async jobs (returns HTTP 409 on conflict).",
			InputSchema: objSchema(map[string]any{
				"task_id":         intProp("REartex task ID"),
				"script":          strProp("Python source code to execute on backend (when runtime='sage', runs under sage --python with standard Python 3 syntax)"),
				"runtime":         strProp("Optional solver runtime: python (default) | sage (SageMath+fpylll) | wsl_python (WSL Linux Python w/ fpylll/angr/triton/keystone/lief)"),
				"intent_id":       intProp("Optional intent node ID"),
				"artifact_id":     intProp("Optional artifact ID (exposes ARTEX_ARTIFACT_PATH)"),
				"wait_seconds":    intProp("Sync wait window before auto-promoting to background job (default: 30, max: 180)"),
				"timeout_seconds": intProp("Total execution timeout in seconds (default: 600, max: 3600)"),
				"checkpoint_key":  strProp("Optional checkpoint directory key"),
				"worker":          strProp("Worker label (default: external-brain)"),
			}, "task_id", "script"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			waitSec := argInt64(args, "wait_seconds")
			if waitSec <= 0 {
				waitSec = 30
			}
			if waitSec > 180 {
				waitSec = 180
			}
			to := argInt64(args, "timeout_seconds")
			if to <= 0 {
				to = 600
			}
			payload := map[string]any{
				"script":          argStr(args, "script"),
				"runtime":         argStr(args, "runtime"),
				"intent_id":       argInt64(args, "intent_id"),
				"artifact_id":     argInt64(args, "artifact_id"),
				"wait_seconds":    waitSec,
				"timeout_seconds": to,
				"checkpoint_key":  argStr(args, "checkpoint_key"),
				"worker":          argStr(args, "worker"),
			}
			httpWait := waitSec
			if to > 0 && to < httpWait {
				httpWait = to
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/solve", tid), payload, time.Duration(httpWait+25)*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_job_start",
			Description: "Start a non-blocking async checkpointed Python solver job (default 600s, max 3600s; mounts ARTEX_CHECKPOINT_DIR & ARTEX_CHECKPOINT_FILE).",
			InputSchema: objSchema(map[string]any{
				"task_id":            intProp("REartex task ID"),
				"script":             strProp("Python source code (required unless resume_from_job_id is set)"),
				"runtime":            strProp("Optional solver runtime: python (default) | sage (SageMath+fpylll) | wsl_python (WSL Linux Python)"),
				"intent_id":          intProp("Optional intent node ID"),
				"artifact_id":        intProp("Optional artifact ID"),
				"timeout_seconds":    intProp("Timeout in seconds (default 600, max 3600)"),
				"checkpoint_key":     strProp("Checkpoint key (exclusive active writer per task+key)"),
				"resume_from_job_id": strProp("Optional previous job_id to resume"),
				"label":              strProp("Short human-readable job label"),
				"worker":             strProp("Worker label (default: external-brain)"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			to := argInt64(args, "timeout_seconds")
			if to <= 0 {
				to = 600
			}
			payload := map[string]any{
				"script":             argStr(args, "script"),
				"runtime":            argStr(args, "runtime"),
				"intent_id":          argInt64(args, "intent_id"),
				"artifact_id":        argInt64(args, "artifact_id"),
				"timeout_seconds":    to,
				"checkpoint_key":     argStr(args, "checkpoint_key"),
				"resume_from_job_id": argStr(args, "resume_from_job_id"),
				"label":              argStr(args, "label"),
				"worker":             argStr(args, "worker"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/solve/jobs", tid), payload, 30*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_job_status",
			Description: "Inspect one async solver job's status/checkpoint/activity_id, or list all solver jobs for a task if job_id is omitted.",
			InputSchema: objSchema(map[string]any{
				"task_id": intProp("REartex task ID"),
				"job_id":  strProp("Optional job ID (omit to list recent jobs)"),
				"limit":   intProp("Max jobs to list when job_id is omitted (default 20)"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			if jid := argStr(args, "job_id"); jid != "" {
				return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/solve/jobs/%s", tid, url.PathEscape(jid)), nil, 20*time.Second)
			}
			lim := argInt64(args, "limit")
			if lim <= 0 {
				lim = 20
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/solve/jobs?limit=%d", tid, lim), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_job_cancel",
			Description: "Cancel a running async solver job while preserving its checkpoint directory on disk.",
			InputSchema: objSchema(map[string]any{
				"task_id": intProp("REartex task ID"),
				"job_id":  strProp("Job ID to cancel"),
			}, "task_id", "job_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, jid := argInt64(args, "task_id"), argStr(args, "job_id")
			if tid <= 0 || jid == "" {
				return "task_id and job_id are required", true
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/solve/jobs/%s/cancel", tid, url.PathEscape(jid)), map[string]any{}, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_job_resume",
			Description: "Resume an interrupted, cancelled, or timed_out async solver job from its saved checkpoint.",
			InputSchema: objSchema(map[string]any{
				"task_id":         intProp("REartex task ID"),
				"job_id":          strProp("Previous job ID to resume"),
				"timeout_seconds": intProp("Optional new timeout in seconds"),
				"label":           strProp("Optional label"),
				"script":          strProp("Optional updated Python script override"),
				"worker":          strProp("Optional worker label"),
			}, "task_id", "job_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, jid := argInt64(args, "task_id"), argStr(args, "job_id")
			if tid <= 0 || jid == "" {
				return "task_id and job_id are required", true
			}
			payload := map[string]any{
				"timeout_seconds": argInt64(args, "timeout_seconds"),
				"label":           argStr(args, "label"),
				"script":          argStr(args, "script"),
				"worker":          argStr(args, "worker"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/solve/jobs/%s/resume", tid, url.PathEscape(jid)), payload, 30*time.Second)
		},
	})

	// 5. RE Artifacts, Bytes, Strings, Symbols, Xrefs, Providers, Import & Annotations
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_inspect_artifact",
			Description: "List task artifacts (if artifact_id omitted) or inspect one artifact's headers, sections, imports, exports, hardening, and analysis records.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Optional artifact ID (omit to list all task artifacts)"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			if aid := argInt64(args, "artifact_id"); aid > 0 {
				return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d", tid, aid), nil, 20*time.Second)
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts", tid), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_read_bytes",
			Description: "Read raw bytes and formatted hexdump from a task artifact at a VA, RVA, or file_offset (max 4096 bytes).",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Artifact ID"),
				"va":          strProp("Virtual address (e.g. '0x140001000')"),
				"rva":         strProp("Relative virtual address"),
				"file_offset": strProp("Raw file offset (e.g. '0x0')"),
				"length":      intProp("Byte count to read (default 128, max 4096)"),
			}, "task_id", "artifact_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			q := url.Values{}
			if v := argStr(args, "va"); v != "" {
				q.Set("va", v)
			} else if v := argStr(args, "rva"); v != "" {
				q.Set("rva", v)
			} else if v := argStr(args, "file_offset"); v != "" {
				q.Set("file_offset", v)
			}
			if l := argInt64(args, "length"); l > 0 {
				q.Set("len", strconv.FormatInt(l, 10))
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/bytes?%s", tid, aid, q.Encode()), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_search_strings",
			Description: "Search static strings extracted from a task artifact.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Artifact ID"),
				"query":       strProp("Substring to search (case-insensitive)"),
				"limit":       intProp("Max matches (default 100)"),
			}, "task_id", "artifact_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			q := url.Values{}
			if v := argStr(args, "query"); v != "" {
				q.Set("q", v)
			}
			if l := argInt64(args, "limit"); l > 0 {
				q.Set("limit", strconv.FormatInt(l, 10))
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/strings?%s", tid, aid, q.Encode()), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_symbols",
			Description: "List indexed symbols for an artifact, or fetch one symbol's disassembly/pseudocode when symbol_id, exact_va, or exact_name is provided.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Artifact ID"),
				"symbol_id":   intProp("Fetch full detail/disasm/pseudocode for this symbol ID"),
				"exact_va":    strProp("Fetch full detail/disasm/pseudocode for symbol at this hex VA"),
				"exact_name":  strProp("Fetch full detail/disasm/pseudocode for symbol with this name"),
				"query":       strProp("Substring filter when listing symbols"),
				"kind":        strProp("Optional symbol kind filter (e.g. 'function', 'data')"),
				"limit":       intProp("Max symbols to list (default 200)"),
			}, "task_id", "artifact_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			if sid := argInt64(args, "symbol_id"); sid != 0 {
				return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/symbols/%d", tid, aid, sid), nil, 30*time.Second)
			}
			if va := argStr(args, "exact_va"); va != "" {
				return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/symbols/0?va=%s", tid, aid, url.QueryEscape(va)), nil, 30*time.Second)
			}
			if nm := argStr(args, "exact_name"); nm != "" {
				return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/symbols/0?name=%s", tid, aid, url.QueryEscape(nm)), nil, 30*time.Second)
			}
			q := url.Values{}
			if v := argStr(args, "query"); v != "" {
				q.Set("q", v)
			}
			if v := argStr(args, "kind"); v != "" {
				q.Set("kind", v)
			}
			if l := argInt64(args, "limit"); l > 0 {
				q.Set("limit", strconv.FormatInt(l, 10))
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/symbols?%s", tid, aid, q.Encode()), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_xrefs",
			Description: "List task-scoped and baseline call/data xrefs for a task artifact (optionally filtered by va or symbol).",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Artifact ID"),
				"va":          strProp("Optional hex VA filter"),
				"symbol":      strProp("Optional symbol name filter"),
				"limit":       intProp("Max xrefs (default 200)"),
			}, "task_id", "artifact_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			q := url.Values{}
			if v := argStr(args, "va"); v != "" {
				q.Set("va", v)
			}
			if v := argStr(args, "symbol"); v != "" {
				q.Set("symbol", v)
			}
			if l := argInt64(args, "limit"); l > 0 {
				q.Set("limit", strconv.FormatInt(l, 10))
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/xrefs?%s", tid, aid, q.Encode()), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_import_analysis",
			Description: "Import task-scoped functions, symbols, and xrefs JSON into an artifact (isolated to this task by default; all va/rva/file_offset/from_va/to_va fields accept hex strings '0x...' or uint64 integers).",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Artifact ID"),
				"provider":    strProp("Provider tag (default: external-static)"),
				"shared":      boolProp("If true, writes to shared baseline instead of task-scoped overrides (default: false)"),
				"functions": map[string]any{
					"type":        "array",
					"description": "Function entries: [{name, va, size, section, signature, disasm, pseudocode}]",
					"items":       map[string]any{"type": "object"},
				},
				"symbols": map[string]any{
					"type":        "array",
					"description": "Data/other symbol entries: [{name, kind, va, size, section}]",
					"items":       map[string]any{"type": "object"},
				},
				"xrefs": map[string]any{
					"type":        "array",
					"description": "Xref entries: [{from_symbol, from_va, to_symbol, to_va, kind}]",
					"items":       map[string]any{"type": "object"},
				},
			}, "task_id", "artifact_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			prov := argStr(args, "provider")
			if prov == "" {
				prov = "external-static"
			}
			payload := map[string]any{"provider": prov}
			for _, k := range []string{"functions", "symbols", "xrefs"} {
				if v, ok := args[k]; ok && v != nil {
					payload[k] = v
				}
			}
			q := "provider=" + url.QueryEscape(prov)
			if argBool(args, "shared", false) {
				q += "&shared=1"
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/import?%s", tid, aid, q), payload, 60*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_run_provider",
			Description: "Run a REartex built-in static analysis provider (die, upx, llvm-objdump, ida, ghidra, kuna, jadx, dnspy, rizin) on an artifact and earn a backend_executed activity_id. Long-running whole-binary analyses automatically promote to HTTP 202 background jobs (deduplicated per artifact+provider; poll with reartex_analyze_job).",
			InputSchema: objSchema(map[string]any{
				"task_id":          intProp("REartex task ID"),
				"artifact_id":      intProp("Artifact ID"),
				"provider":         enumProp("Static provider to run", "die", "upx", "llvm-objdump", "ida", "ghidra", "kuna", "jadx", "dnspy", "rizin"),
				"start_address":    strProp("Optional start hex VA (for llvm-objdump or kuna)"),
				"stop_address":     strProp("Optional stop hex VA (for llvm-objdump)"),
				"target_addresses": strProp("Optional comma-separated hex VAs (recommended on large rebuilt binaries to inspect patched functions without re-analyzing static libraries)"),
				"deobfuscate":      strProp("Optional kuna --deobfuscate mode (auto | off | devirtualize)"),
				"assertions":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional inline kuna --assert directives (e.g. 'jumptable 0x...'; @file paths disallowed)"},
				"async":            boolProp("If true, return HTTP 202 immediately with job_id while analysis runs in background"),
				"wait_seconds":     intProp("Optional sync wait window in seconds (1..300, default 120) before auto-promoting to HTTP 202 background job"),
				"intent_id":        intProp("Optional intent node ID"),
				"worker":           strProp("Worker label (default: external-brain)"),
			}, "task_id", "artifact_id", "provider"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			payload := map[string]any{
				"provider":         argStr(args, "provider"),
				"start_address":    argStr(args, "start_address"),
				"stop_address":     argStr(args, "stop_address"),
				"target_addresses": argStr(args, "target_addresses"),
				"deobfuscate":      argStr(args, "deobfuscate"),
				"intent_id":        argInt64(args, "intent_id"),
				"worker":           argStr(args, "worker"),
			}
			if argBool(args, "async", false) {
				payload["async"] = true
			}
			if ws := argInt64(args, "wait_seconds"); ws > 0 {
				payload["wait_seconds"] = ws
			}
			if rawAsserts, ok := args["assertions"]; ok && rawAsserts != nil {
				payload["assertions"] = rawAsserts
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/analyze", tid, aid), payload, 320*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_analyze_job",
			Description: "List, poll, or cancel background static-provider analysis jobs (HTTP 202 jobs from reartex_run_provider).",
			InputSchema: objSchema(map[string]any{
				"task_id": intProp("REartex task ID"),
				"job_id":  strProp("Optional job ID to inspect or cancel; omit to list recent analyze jobs for the task"),
				"action":  enumProp("Operation: status (default) or cancel", "status", "cancel"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			jid := strings.TrimSpace(argStr(args, "job_id"))
			action := strings.ToLower(strings.TrimSpace(argStr(args, "action")))
			if jid == "" {
				return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/analyze/jobs", tid), nil, 15*time.Second)
			}
			if action == "cancel" {
				return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/analyze/jobs/%s/cancel", tid, jid), map[string]any{}, 15*time.Second)
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/analyze/jobs/%s", tid, jid), nil, 15*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_extract_archive",
			Description: "Unpack a compressed archive artifact (.rar/.zip/.7z/.tar/.gz, optionally password-protected) into read-only child artifacts attached to the task and earn a backend_executed activity_id.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Archive artifact ID to extract"),
				"password":    strProp("Optional archive password"),
				"role":        strProp("Optional role for extracted child artifacts (default: extracted)"),
				"intent_id":   intProp("Optional intent node ID"),
				"worker":      strProp("Worker label (default: external-brain)"),
			}, "task_id", "artifact_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			payload := map[string]any{
				"password":  argStr(args, "password"),
				"role":      argStr(args, "role"),
				"intent_id": argInt64(args, "intent_id"),
				"worker":    argStr(args, "worker"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/extract", tid, aid), payload, 120*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_annotate",
			Description: "Create a task-scoped RE annotation at a coordinate (va/rva/file_offset accept hex strings '0x...' or uint64 integers). Returns id for evidence_ref 'annotation:<id>'.",
			InputSchema: objSchema(map[string]any{
				"task_id":      intProp("REartex task ID"),
				"artifact_id":  intProp("Artifact ID"),
				"va":           strProp("Virtual address (hex string '0x...' or uint64)"),
				"rva":          strProp("Optional RVA"),
				"file_offset":  strProp("Optional file offset"),
				"renamed_to":   strProp("Optional clean symbol rename"),
				"label":        strProp("Optional short tag"),
				"comment":      strProp("Technical annotation comment"),
				"status":       enumProp("Epistemic status (default: observation; 'verified' requires evidence_ref)", "observation", "hypothesis", "verified"),
				"evidence_ref": strProp("Optional traceable evidence ref (e.g. 'fact:12', 'activity:99')"),
			}, "task_id", "artifact_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"artifact_id":  argInt64(args, "artifact_id"),
				"va":           args["va"],
				"rva":          args["rva"],
				"file_offset":  args["file_offset"],
				"renamed_to":   argStr(args, "renamed_to"),
				"label":        argStr(args, "label"),
				"comment":      argStr(args, "comment"),
				"status":       argStr(args, "status"),
				"evidence_ref": argStr(args, "evidence_ref"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/annotations", tid), payload, 20*time.Second)
		},
	})

	// 6. Execution Flow
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_get_flow",
			Description: "Fetch the saved Execution Flow JSON and provenance summary for a task (SVG omitted by default).",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"include_svg": boolProp("Include rendered SVG string (default: false)"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			q := "?include_svg=0"
			if argBool(args, "include_svg", false) {
				q = ""
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/flow%s", tid, q), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_set_flow",
			Description: "Publish the verified Execution Flow Graph (defaults to strict=true enforcing task-scoped evidence_refs on every confirmed stage and edge). Give each distinct verified mechanism its own stage with step, phase, title, canonical kind, action, technique, details[], va, symbol_name, and evidence_refs, plus top-level summary_bar.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"title":       strProp("Diagram title, e.g. 'Execution Flow — target.exe'"),
				"summary_bar": strProp("Concise end-to-end summary pill, e.g. 'Entry -> Anti-Debug -> Real Checker -> Verdict'"),
				"layout":      enumProp("Layout hint (default: two_row_zigzag)", "two_row_zigzag", "main_chain_branch", "three_lanes"),
				"source_note": strProp("Optional source attribution note"),
				"strict":      boolProp("Enforce verified task evidence_refs on every confirmed stage/edge (default: true)"),
				"stages": map[string]any{
					"type":        "array",
					"description": "Ordered verified stages (each distinct mechanism gets its own card)",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"id":            strProp("Unique stage ID"),
							"step":          intProp("1..N circular badge for main path; 0 for side/decoy branches"),
							"phase":         strProp("Optional phase header, e.g. 'Phase 1: Entry'"),
							"title":         strProp("Concise card title (required)"),
							"kind":          enumProp("Canonical visual stage kind", "entry", "stage", "decision", "hook", "transform", "data", "real", "decoy", "sink"),
							"artifact_id":   intProp("REartex artifact ID for click-to-code navigation"),
							"va":            strProp("Hex VA ('0x...') or uint64"),
							"symbol_name":   strProp("Optional symbol/function name"),
							"action":        strProp("Concise action verb phrase"),
							"technique":     strProp("Concise mechanism/API tag"),
							"details":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "2-3 concise technical bullets rendered on the card"},
							"status":        enumProp("confirmed (solid) or inferred (dashed)", "confirmed", "inferred"),
							"evidence_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Verified task refs: fact:<id>, finding:<id>, annotation:<id>, activity:<id>"},
							"row":           intProp("Optional explicit row hint (1-4)"),
						},
						"required": []string{"id", "title"},
					},
				},
				"edges": map[string]any{
					"type":        "array",
					"description": "Labeled typed edges between stages",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"from":          strProp("Source stage ID"),
							"to":            strProp("Target stage ID"),
							"label":         strProp("Concise branch condition or data transfer label"),
							"kind":          enumProp("Canonical visual edge kind", "flow", "branch_real", "decoy", "hook", "data_mutate", "unpack", "ipc"),
							"status":        enumProp("confirmed (solid arrow) or inferred (dashed arrow)", "confirmed", "inferred"),
							"evidence_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						},
						"required": []string{"from", "to"},
					},
				},
			}, "task_id", "title", "stages"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"title":       argStr(args, "title"),
				"summary_bar": argStr(args, "summary_bar"),
				"layout":      argStr(args, "layout"),
				"source_note": argStr(args, "source_note"),
				"stages":      args["stages"],
				"edges":       args["edges"],
			}
			q := "?strict=1"
			if !argBool(args, "strict", true) {
				q = ""
			}
			txt, isErr := s.callAPI(ctx, http.MethodPut, fmt.Sprintf("/api/tasks/%d/re/flow%s", tid, q), payload, 30*time.Second)
			if isErr {
				return txt, true
			}
			return omitInlineSVG(txt), false
		},
	})

	// 8. Malware Intelligence Sources, Claims & Report Citations
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_record_intel_source",
			Description: "Record an external intelligence source (title, publisher, url, publication/update/access dates, origin_type, cited_source_id, access_status, scope_note). Returns evidence_ref 'src:<id>'. Carries no blanket source-level verified flag.",
			InputSchema: objSchema(map[string]any{
				"task_id":          intProp("REartex task ID"),
				"id":               intProp("Optional existing source ID to update"),
				"title":            strProp("Document or post title"),
				"publisher":        strProp("Publishing organization or researcher"),
				"url":              strProp("Canonical http(s) URL"),
				"source_type":      enumProp("Optional source category (auto-inferred when omitted)", "vendor_blog", "advisory", "sandbox", "social_post", "dataset", "news", "report", "other"),
				"published_at":     strProp("Publication date (e.g. 2026-06-02)"),
				"updated_at_src":   strProp("Revision or erratum date"),
				"accessed_at":      strProp("Date analyst read the source"),
				"origin_type":      enumProp("Source origin provenance", "original_observation", "cited_secondary", "mixed", "unknown"),
				"cited_source_id":  intProp("Optional upstream IntelSource ID on this task"),
				"cited_source_ref": strProp("Optional descriptor if upstream original was unreachable"),
				"access_status":    enumProp("Read depth", "full_text_read", "excerpt_only", "secondary_only", "unreachable"),
				"scope_note":       strProp("Observation window, metric units/denominators, or erratum details"),
			}, "task_id", "title", "publisher"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"id":               argInt64(args, "id"),
				"title":            argStr(args, "title"),
				"publisher":        argStr(args, "publisher"),
				"url":              argStr(args, "url"),
				"source_type":      argStr(args, "source_type"),
				"published_at":     argStr(args, "published_at"),
				"updated_at_src":   argStr(args, "updated_at_src"),
				"accessed_at":      argStr(args, "accessed_at"),
				"origin_type":      argStr(args, "origin_type"),
				"cited_source_ref": argStr(args, "cited_source_ref"),
				"access_status":    argStr(args, "access_status"),
				"scope_note":       argStr(args, "scope_note"),
			}
			if csid := argInt64(args, "cited_source_id"); csid > 0 {
				payload["cited_source_id"] = csid
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/sources", tid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_record_intel_claim",
			Description: "Record a scoped analytical claim with passage-level evidence_links (supports|contradicts|limits, original_observation|cited_secondary). Returns evidence_ref 'claim:<id>' and independent_observation_count.",
			InputSchema: objSchema(map[string]any{
				"task_id":          intProp("REartex task ID"),
				"id":               intProp("Optional existing claim ID to update"),
				"statement":        strProp("Concrete scoped claim statement"),
				"subject":          strProp("Exact measured entity, metric, or component"),
				"timeframe":        strProp("Observation timeframe"),
				"scope":            strProp("Applicability bounds and denominator"),
				"confidence":       enumProp("Analytic confidence", "high", "moderate", "low", "insufficient"),
				"rationale":        strProp("Justification for confidence and unit/denominator audit"),
				"revision_trigger": strProp("Concrete new data that would revise the assessment"),
				"category":         enumProp("Evidence tier", "sample_direct", "external_context", "synthesis"),
				"evidence_links": map[string]any{
					"type":        "array",
					"description": "Passage-level links with source_id or internal_ref, locator, origin_kind, relation, excerpt",
					"items":       map[string]any{"type": "object"},
				},
			}, "task_id", "statement", "subject", "scope", "rationale", "evidence_links"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"id":               argInt64(args, "id"),
				"statement":        argStr(args, "statement"),
				"subject":          argStr(args, "subject"),
				"timeframe":        argStr(args, "timeframe"),
				"scope":            argStr(args, "scope"),
				"confidence":       argStr(args, "confidence"),
				"rationale":        argStr(args, "rationale"),
				"revision_trigger": argStr(args, "revision_trigger"),
				"category":         argStr(args, "category"),
				"evidence_links":   args["evidence_links"],
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/claims", tid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_render_report_citations",
			Description: "Convert internal tracking tokens (fact:N, finding:N, src:N, claim:N) in Markdown into readable [1], [2] citations. Use style=\"client\" for a clean source+URL table (stripping internal fact/finding/claim tokens) or style=\"audit\" (default) for the full 5-column internal traceability table.",
			InputSchema: objSchema(map[string]any{
				"task_id":  intProp("REartex task ID"),
				"markdown": strProp("Optional Markdown text (defaults to saved client report)"),
				"language": enumProp("Output language for reference table", "vi", "en"),
				"style":    enumProp("Reference table format: client (clean source+URL) or audit (5-column trace table)", "client", "audit"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"markdown": argStr(args, "markdown"),
				"language": argStr(args, "language"),
				"style":    argStr(args, "style"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/client-report/citations/render", tid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_validate_report_citations",
			Description: "Validate citation links in the saved (or supplied) client report after editing: checks raw internal tokens, dangling refs, unresolved [N] footnotes, broken claim links, and circular source chains.",
			InputSchema: objSchema(map[string]any{
				"task_id":  intProp("REartex task ID"),
				"markdown": strProp("Optional Markdown text (defaults to saved client report)"),
				"language": enumProp("Language hint", "vi", "en"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"markdown": argStr(args, "markdown"),
				"language": argStr(args, "language"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/client-report/citations/validate", tid), payload, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_get_report_flow",
			Description: "Fetch the decoupled Report Flow diagram (separate from Binary Topology's Execution Flow), including topology diagnostics (linear vs branched vs swimlane_branched), source_execution_hash, and whether Execution Flow changed since seeding.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"include_svg": boolProp("Include rendered SVG markup (default false to save context)"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			q := "?include_svg=0"
			if argBool(args, "include_svg", false) {
				q = "?include_svg=1"
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/report-flow%s", tid, q), nil, 20*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_set_report_flow",
			Description: "Save the decoupled Report Flow diagram (independent of Binary Topology Execution Flow). Supports multi-zone swimlanes (stage.zone), parallel/conditional branching (layout='auto_branched'), inline substeps (stage.substeps), dashed inferred/external edges, and traceable evidence_refs (fact:N, finding:N, src:N, claim:N).",
			InputSchema: objSchema(map[string]any{
				"expected_revision":         strProp("Pass report_flow.revision from reartex_get_report_flow, or new for creation"),
				"task_id":                   intProp("REartex task ID"),
				"title":                     strProp("Diagram title (English)"),
				"layout":                    strProp("Layout hint: auto_branched (default) | swimlanes | two_row_zigzag"),
				"summary_bar":               strProp("Concise bottom summary strip"),
				"source_note":               strProp("Optional attribution/scope note"),
				"stages":                    map[string]any{"type": "array", "description": "Array of FlowStage objects (id, step, title, zone, icon, artifacts, action, technique, details, substeps, status, evidence_refs)"},
				"edges":                     map[string]any{"type": "array", "description": "Array of FlowEdge objects (from, to, label, kind, status, evidence_refs)"},
				"capabilities":              map[string]any{"type": "array", "description": "Optional terminal capability items ({icon, label})"},
				"expected_execution_hash":   strProp("Execution Flow current_execution_hash seen before acknowledging or seeding"),
				"acknowledge_source_change": boolProp("Set true to acknowledge Execution Flow drift without overwriting your Report Flow edits"),
				"strict":                    boolProp("Set true to fail closed (422) if any confirmed stage/edge lacks valid evidence_refs"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"expected_revision":         argStr(args, "expected_revision"),
				"title":                     argStr(args, "title"),
				"layout":                    argStr(args, "layout"),
				"summary_bar":               argStr(args, "summary_bar"),
				"source_note":               argStr(args, "source_note"),
				"stages":                    args["stages"],
				"edges":                     args["edges"],
				"capabilities":              args["capabilities"],
				"expected_execution_hash":   argStr(args, "expected_execution_hash"),
				"acknowledge_source_change": argBool(args, "acknowledge_source_change", false),
			}
			q := ""
			if argBool(args, "strict", false) {
				q = "?strict=1"
			}
			return s.callAPI(ctx, http.MethodPut, fmt.Sprintf("/api/tasks/%d/re/report-flow%s", tid, q), payload, 25*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_upload_report_flow_image",
			Description: "Upload bespoke agent-generated Report Flow artwork (hand-crafted 1920x1080 SVG or rendered PNG/JPEG following malware-report-flow skill & references/lxbase_flow_reference.png) directly as assets/report_flow.png|svg. Preferred over JSON box auto-rendering for publication-grade client reports.",
			InputSchema: objSchema(map[string]any{
				"expected_revision": strProp("Pass report_flow.revision from reartex_get_report_flow, or new for creation"),
				"task_id":           intProp("REartex task ID"),
				"svg":               strProp("Bespoke 1920x1080 SVG markup (preferred for crisp vector icons and exact technical text)"),
				"image_base64":      strProp("Base64-encoded PNG or JPEG flow diagram"),
				"title":             strProp("Optional diagram title metadata"),
				"summary_bar":       strProp("Optional short summary line"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			svg := argStr(args, "svg")
			imgB64 := argStr(args, "image_base64")
			if strings.TrimSpace(svg) == "" && strings.TrimSpace(imgB64) == "" {
				return "either svg or image_base64 is required", true
			}
			payload := map[string]any{
				"expected_revision": argStr(args, "expected_revision"),
				"svg":               svg,
				"image_base64":      imgB64,
				"title":             argStr(args, "title"),
				"summary_bar":       argStr(args, "summary_bar"),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/report-flow/image", tid), payload, 30*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_seed_report_flow",
			Description: "One-way seed the decoupled Report Flow from Binary Topology's current Execution Flow (records source_execution_hash & preserves evidence_refs). Fails with 409 if a Report Flow already exists unless overwrite=true.",
			InputSchema: objSchema(map[string]any{
				"expected_revision":       strProp("Pass report_flow.revision from reartex_get_report_flow, or new for creation"),
				"task_id":                 intProp("REartex task ID"),
				"expected_execution_hash": strProp("Execution Flow current_execution_hash seen before acknowledging or seeding"),
				"overwrite":               boolProp("Must be true to overwrite an existing Report Flow (default false preserves edits)"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			payload := map[string]any{
				"expected_revision":       argStr(args, "expected_revision"),
				"expected_execution_hash": argStr(args, "expected_execution_hash"),
				"overwrite":               argBool(args, "overwrite", false),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/report-flow/seed", tid), payload, 20*time.Second)
		},
	})
}

// These tools only create new report figures. Do not pass arbitrary capture
// arguments through to the server (in particular, never replace approved media).
func (s *MCPServer) registerReportIllustrations() {
	add := func(name, description, path string, props map[string]any, required ...string) {
		props["task_id"] = intProp("REartex task ID")
		props["title"] = strProp("Report figure title")
		props["description"] = strProp("Caption and scope")
		props["artifact_id"] = intProp("Optional supporting artifact in this task")
		props["evidence_ref"] = strProp("Reference in this task: fact, claim, src, activity, annotation or finding")
		schema := objSchema(props, append([]string{"task_id", "title", "evidence_ref"}, required...)...)
		schema["additionalProperties"] = false
		s.addTool(mcpTool{Def: mcpToolDef{Name: name, Description: description, InputSchema: schema},
			Handler: func(ctx context.Context, args map[string]any) (string, bool) {
				id := argInt64(args, "task_id")
				if id <= 0 {
					return "positive task_id required", true
				}
				body := map[string]any{}
				for k, v := range args {
					if _, ok := props[k]; !ok {
						return "unexpected illustration argument: " + k, true
					}
					if k != "task_id" {
						body[k] = v
					}
				}
				if path == "capture" {
					body["mode"] = "snippet"
				}
				return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/pocs/%s", id, path), body, 55*time.Second)
			},
		})
	}
	codes := map[string]any{"type": "array", "items": map[string]any{"type": "string", "pattern": "^[A-Za-z]{2}$"}, "uniqueItems": true}
	add("reartex_render_world_map", "Render an offline report illustration of one or two country groups. Supply distinct labels describing the evidence. Review before approval.", "world-map", map[string]any{
		"primary": codes, "secondary": codes, "primary_label": strProp("Meaning of the primary group"), "secondary_label": strProp("Required if secondary is given"),
	}, "primary", "primary_label")
	add("reartex_render_snippet", "Illustrate a verbatim passage in the referenced record. For src or claim use a recorded evidence link excerpt. Creates unapproved media.", "capture", map[string]any{
		"snippet": strProp("Exact excerpt, 1–90 lines"), "language": enumProp("Display syntax", "text", "json", "http", "shell", "powershell", "asm", "hexdump", "llvm"),
		"highlight_lines": map[string]any{"type": "array", "items": intProp("1-based line in the excerpt")},
		"callouts":        map[string]any{"type": "array", "items": objSchema(map[string]any{"line": intProp("1-based line"), "label": strProp("Analyst note"), "tone": enumProp("Color", "blue", "amber", "red", "green")}, "line", "label")},
		"theme":           enumProp("Palette", "light", "dark"), "auto_width": boolProp("Fit the excerpt"), "width_px": intProp("Frame width in CSS pixels"),
	}, "snippet", "language")

	// Managed persistent headless IDA (idalib) & IDB mutation tools (100% logged in REartex Sessions & re_idb_ops)
	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_idb_apply_ops",
			Description: "Apply undoable IDA Pro (.i64) edits via REartex's managed persistent headless idalib session (with idat64 fallback), automatically syncing refreshed Hex-Rays pseudocode/ASM to PostgreSQL and logging to Sessions. Supports rename_symbol, rename_lvar, retype_symbol, retype_lvar, define_type (C struct/enum or '#til ntapi'), set_num_format (char|hex|dec|bin|oct|default|enum:<EnumOrConstantName> like 'enum:STATUS_ACCESS_VIOLATION' or 'enum:PAGE_EXECUTE_READWRITE'), set_comment ('L<n>' for pseudocode line), patch_bytes, undefine, make_code, make_func, make_data, make_offset, make_string.",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Artifact ID in this task"),
				"compact":     boolProp("Omit bulky refreshed symbol bodies from HTTP reply (still saved to DB)"),
				"author":      strProp("Optional author label (default: external-brain)"),
				"ops": map[string]any{
					"type":        "array",
					"description": "Ordered batch of IDA edits (max 100)",
					"items": objSchema(map[string]any{
						"op_kind":     enumProp("Mutation kind", "rename_symbol", "rename_lvar", "retype_symbol", "retype_lvar", "define_type", "set_num_format", "set_comment", "patch_bytes", "undefine", "make_code", "make_func", "make_data", "make_offset", "make_string"),
						"va":          strProp("Target virtual address (hex, e.g. 0x10009d05; optional/0 for define_type)"),
						"func_va":     strProp("Owning function start VA (recommended for rename_lvar/retype_lvar/set_num_format/L<n> set_comment)"),
						"target_name": strProp("Local variable name, 'L<n>' line, or literal value / 'L<n>:0x...' for set_num_format"),
						"new_value":   strProp("New name, C type declaration, number format (e.g. 'hex', 'enum:STATUS_ACCESS_VIOLATION'), or comment"),
						"hex_bytes":   strProp("Hex bytes for patch_bytes"),
						"size":        intProp("Byte length for undefine/make_data/make_offset/make_string"),
						"note":        strProp("Brief rationale"),
					}, "op_kind"),
				},
			}, "task_id", "artifact_id", "ops"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			author := argStr(args, "author")
			if author == "" {
				author = "external-brain"
			}
			payload := map[string]any{
				"ops":     args["ops"],
				"author":  author,
				"compact": argBool(args, "compact", true),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/idb/mutate", tid, aid), payload, 90*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_idb_session_exec",
			Description: "Execute bounded IDAPython directly inside REartex's managed persistent headless idalib session for a task's isolated .i64 overlay (~15-50ms warm). Every call is recorded in REartex Sessions (backend_executed); when mutate=true, commits an atomic .i64 snapshot, logs an idapython audit op, and syncs refreshed Hex-Rays pseudocode/ASM for refresh_vas and modified functions into PostgreSQL. Pre-loaded helpers: ida_*, idautils, idc, idaapi, hexrays, image_base, refresh_va(ea), apply_enum(func_ea, target, enum_spec), ensure_standard_tils().",
			InputSchema: objSchema(map[string]any{
				"task_id":     intProp("REartex task ID"),
				"artifact_id": intProp("Artifact ID in this task"),
				"script":      strProp("IDAPython script to execute (max 32 KiB)"),
				"mutate":      boolProp("Set true to persist .i64 mutations and refresh touched symbols in DB (default: false read-only inspection)"),
				"refresh_vas": map[string]any{"type": "array", "items": strProp("Function VAs (hex) to re-decompile and sync after mutate=true")},
				"note":        strProp("Brief rationale logged in Sessions and IDB ledger"),
				"timeout_sec": intProp("Timeout in seconds (default 30, max 90)"),
				"compact":     boolProp("Omit refreshed symbol pseudocode/disasm from reply (still synced to DB)"),
			}, "task_id", "artifact_id", "script"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid, aid := argInt64(args, "task_id"), argInt64(args, "artifact_id")
			if tid <= 0 || aid <= 0 {
				return "task_id and artifact_id are required", true
			}
			payload := map[string]any{
				"script":      argStr(args, "script"),
				"mutate":      argBool(args, "mutate", false),
				"refresh_vas": args["refresh_vas"],
				"note":        argStr(args, "note"),
				"timeout_sec": argInt64(args, "timeout_sec"),
				"compact":     argBool(args, "compact", true),
			}
			return s.callAPI(ctx, http.MethodPost, fmt.Sprintf("/api/tasks/%d/re/artifacts/%d/idb/session/exec", tid, aid), payload, 100*time.Second)
		},
	})

	s.addTool(mcpTool{
		Def: mcpToolDef{
			Name:        "reartex_idb_sessions",
			Description: "Inspect active REartex-managed persistent headless idalib sessions and runtime status for a task.",
			InputSchema: objSchema(map[string]any{
				"task_id": intProp("REartex task ID"),
			}, "task_id"),
		},
		Handler: func(ctx context.Context, args map[string]any) (string, bool) {
			tid := argInt64(args, "task_id")
			if tid <= 0 {
				return "task_id is required", true
			}
			return s.callAPI(ctx, http.MethodGet, fmt.Sprintf("/api/tasks/%d/re/idb/sessions", tid), nil, 15*time.Second)
		},
	})
}
