package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMCPServer_ProtocolResourcesToolsAndAutoRelogin(t *testing.T) {
	var loginCount atomic.Int32
	var handoffHits atomic.Int32
	var gotStrictFlow bool
	var gotFactStructured bool

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" && r.Method == http.MethodPost {
			n := loginCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"tok-` + string(rune('0'+n)) + `"}`))
			return
		}
		auth := r.Header.Get("Authorization")
		if auth == "" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}

		// Simulate expired token on the first handoff call to verify transparent 401 re-login!
		if r.URL.Path == "/api/tasks/16/brain/handoff" {
			if handoffHits.Add(1) == 1 && auth == "Bearer tok-1" {
				http.Error(w, "expired token", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "text/markdown")
			_, _ = w.Write([]byte("# REartex Task #16 Handoff"))
			return
		}

		switch {
		case r.URL.Path == "/api/brain/docs":
			w.Header().Set("Content-Type", "text/markdown")
			_, _ = w.Write([]byte("# REartex Manual"))
		case r.URL.Path == "/api/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"openapi":"3.1.0","paths":{}}`))
		case r.URL.Path == "/api/skills":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"name":"re-artex-api","description":"REartex manual"}]`))
		case r.URL.Path == "/api/skills/re-artex-api/files/SKILL.md":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"content":"# Skill re-artex-api body"}`))
		case r.URL.Path == "/api/tasks/16/brain/facts" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["structured"].(map[string]any); ok {
				gotFactStructured = true
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":301,"evidence_ref":"fact:301"}`))
		case r.URL.Path == "/api/tasks/16/re/flow" && r.Method == http.MethodPut:
			if r.URL.Query().Get("strict") == "1" {
				gotStrictFlow = true
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"flow_graph":{"title":"T"},"svg":"<svg>HUGE_SVG_PAYLOAD</svg>","warnings":[]}`))
		case r.URL.Path == "/api/tasks/16/brain/activity" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"activities":[{"id":2108,"kind":"tool_result","summary":"bytes=16"}],"count":1}`))
		case r.URL.Path == "/api/tasks/16/brain/activity/2108" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":2108,"summary":"bytes=16","detail":"exit_code=0\n--- stdout ---\nbytes=16\n","activity":{"id":2108,"kind":"tool_result","tool":"re_python_solve","summary":"bytes=16"}}`))
		case r.URL.Path == "/api/tasks/16/re/solve" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"checkpoint locked"}`))
		default:
			http.Error(w, "unexpected route "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer mock.Close()

	client := NewAPIClient(mock.URL, "", "ARTEX", "secret")
	srv := NewMCPServer(client)

	// 1. Test full stdio session: initialize + notification + ping + tools/list
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected exactly 3 responses (notification must produce no response), got %d:\n%s", len(lines), out.String())
	}

	var initResp rpcResponse
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("decode initResp: %v", err)
	}
	initRes := initResp.Result.(map[string]any)
	if initRes["protocolVersion"] != "2025-03-26" || !strings.Contains(initRes["instructions"].(string), "reartex_handoff") {
		t.Fatalf("unexpected initialize result: %+v", initRes)
	}

	var listResp rpcResponse
	if err := json.Unmarshal([]byte(lines[2]), &listResp); err != nil {
		t.Fatalf("decode listResp: %v", err)
	}
	toolsRaw := listResp.Result.(map[string]any)["tools"].([]any)
	if len(toolsRaw) != 29 {
		t.Fatalf("expected 29 MCP tools, got %d", len(toolsRaw))
	}
	foundSetFlow := false
	foundListAct := false
	foundGetAct := false
	for _, item := range toolsRaw {
		m := item.(map[string]any)
		if m["name"] == "" || m["description"] == "" {
			t.Fatalf("tool missing name/description: %+v", m)
		}
		if m["name"] == "reartex_list_activities" {
			foundListAct = true
		}
		if m["name"] == "reartex_get_activity" {
			foundGetAct = true
		}
		if m["name"] == "reartex_set_flow" {
			foundSetFlow = true
			rawSchema, _ := json.Marshal(m["inputSchema"])
			for _, want := range []string{"summary_bar", "branch_real", "data_mutate", "decision", "transform", "evidence_refs"} {
				if !strings.Contains(string(rawSchema), want) {
					t.Errorf("reartex_set_flow schema missing %q", want)
				}
			}
		}
	}
	if !foundSetFlow || !foundListAct || !foundGetAct {
		t.Fatalf("missing expected MCP tools: set_flow=%v list_activities=%v get_activity=%v", foundSetFlow, foundListAct, foundGetAct)
	}

	// 2. Test resources/list & resources/read
	rList := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`))
	rListJSON, _ := json.Marshal(rList.Result)
	for _, want := range []string{"reartex://docs/api", "reartex://docs/openapi", "reartex://skills/re-artex-api"} {
		if !strings.Contains(string(rListJSON), want) {
			t.Errorf("resources/list missing %q: %s", want, string(rListJSON))
		}
	}

	rRead := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"reartex://skills/re-artex-api"}}`))
	if rRead.Error != nil || !strings.Contains(mustJSON(rRead.Result), "# Skill re-artex-api body") {
		t.Fatalf("resources/read skill failed: %+v", rRead)
	}

	// 3. Test tools/call: reartex_handoff (triggers 401 -> auto re-login!)
	hoCall := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"reartex_handoff","arguments":{"task_id":16,"format":"markdown"}}}`))
	hoRes := hoCall.Result.(map[string]any)
	if hoRes["isError"].(bool) || !strings.Contains(mustJSON(hoRes["content"]), "# REartex Task #16 Handoff") {
		t.Fatalf("reartex_handoff call failed: %+v", hoRes)
	}
	if loginCount.Load() < 2 {
		t.Fatalf("expected transparent 401 re-login (>=2 logins), got %d", loginCount.Load())
	}

	// 4. Test tools/call: reartex_record_fact with structured JSON
	factCall := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"reartex_record_fact","arguments":{"task_id":16,"fact_type":"math_model","summary":"M","structured":{"P":"0x123"}}}}`))
	if !gotFactStructured || factCall.Result.(map[string]any)["isError"].(bool) {
		t.Fatalf("reartex_record_fact failed: structured=%v resp=%+v", gotFactStructured, factCall)
	}

	// 5. Test tools/call: reartex_set_flow defaults to strict=1 and omits inline SVG
	flowCall := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"reartex_set_flow","arguments":{"task_id":16,"title":"T","stages":[{"id":"s1","title":"Entry"}]}}}`))
	flowTxt := mustJSON(flowCall.Result.(map[string]any)["content"])
	if !gotStrictFlow || strings.Contains(flowTxt, "HUGE_SVG_PAYLOAD") || !strings.Contains(flowTxt, "svg omitted") {
		t.Fatalf("reartex_set_flow strict/svg check failed: strict=%v text=%s", gotStrictFlow, flowTxt)
	}

	// 6. Test read-only activity tools: reartex_list_activities & reartex_get_activity
	laCall := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"reartex_list_activities","arguments":{"task_id":16,"limit":10}}}`))
	laRes := laCall.Result.(map[string]any)
	laText := laRes["content"].([]map[string]any)[0]["text"].(string)
	if laRes["isError"].(bool) || !strings.Contains(laText, `"count":1`) {
		t.Fatalf("reartex_list_activities failed: %+v", laRes)
	}
	gaCall := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"reartex_get_activity","arguments":{"task_id":16,"activity_id":2108}}}`))
	gaRes := gaCall.Result.(map[string]any)
	gaText := gaRes["content"].([]map[string]any)[0]["text"].(string)
	if gaRes["isError"].(bool) || !strings.Contains(gaText, "bytes=16") {
		t.Fatalf("reartex_get_activity failed: %+v", gaRes)
	}

	// 7. Test HTTP error propagation -> isError=true
	errCall := srv.HandleMessage(context.Background(), []byte(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"reartex_run_solve","arguments":{"task_id":16,"script":"print(1)"}}}`))
	errRes := errCall.Result.(map[string]any)
	if !errRes["isError"].(bool) || !strings.Contains(mustJSON(errRes["content"]), "HTTP 409") {
		t.Fatalf("expected isError=true with HTTP 409, got %+v", errRes)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
