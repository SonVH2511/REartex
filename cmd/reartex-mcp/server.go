package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	mcpServerName    = "reartex-mcp"
	mcpServerVersion = "1.6.2"
	mcpInstructions  = "REartex Reverse Engineering & External-Brain MCP Server. Always start on a task by calling reartex_handoff (SVG-free 1-call snapshot). Use reartex_get_activity / reartex_list_activities (read-only) to cross-check original tool outputs from prior turns. Read reartex://docs/api or reartex_get_skill (re-artex-api, re-methodology, re-solvers-and-crypto) before complex workflows. For multi-source defensive assessments use reartex_get_skill with threat-intelligence and its references/source-evaluation.md and references/intelligence-synthesis.md before writing. For client reports read malware-report and references/writing.md via reartex_get_skill. For images or Word delivery also read references/evidence-and-delivery.md and flag any uninspected figures or pages. Run critical solver/verification scripts through reartex_run_solve (may return HTTP 202 when auto-promoted) or reartex_job_start (script-managed checkpoints) to record backend_executed provenance, and verify assumptions and expected values independently. Persist math_model (with structured JSON + model_ref), milestone (for verified refutations and stage milestones), and dead_end (with scope JSON for bounded negative results) when evidence changes, and publish detailed canonical Execution Flows via reartex_set_flow."
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpToolHandler func(ctx context.Context, args map[string]any) (string, bool)

type mcpTool struct {
	Def     mcpToolDef
	Handler mcpToolHandler
}

type MCPServer struct {
	client  *APIClient
	tools   []mcpTool
	byName  map[string]mcpTool
	writeMu sync.Mutex
}

func NewMCPServer(client *APIClient) *MCPServer {
	s := &MCPServer{
		client: client,
		byName: map[string]mcpTool{},
	}
	s.registerTools()
	return s
}

func (s *MCPServer) addTool(t mcpTool) {
	s.tools = append(s.tools, t)
	s.byName[t.Def.Name] = t
}

// ServeStdio speaks line-delimited JSON-RPC 2.0 over r/w per the MCP stdio transport spec.
func (s *MCPServer) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	// Allow large scripts / symbol import payloads (up to 16 MiB per message).
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		resp := s.HandleMessage(ctx, []byte(line))
		if resp == nil {
			continue
		}
		if err := s.writeResponse(w, resp); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return nil
}

func (s *MCPServer) writeResponse(w io.Writer, resp *rpcResponse) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// HandleMessage processes one JSON-RPC 2.0 request and returns nil for notifications.
func (s *MCPServer) HandleMessage(ctx context.Context, raw []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		}
	}

	// JSON-RPC notifications omit "id" and MUST NOT receive a response.
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"

	switch req.Method {
	case "notifications/initialized", "notifications/cancelled", "initialized":
		return nil

	case "initialize":
		proto := "2024-11-05"
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &p) == nil && strings.TrimSpace(p.ProtocolVersion) != "" {
			proto = strings.TrimSpace(p.ProtocolVersion)
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    mcpServerName,
					"version": mcpServerVersion,
				},
				"instructions": mcpInstructions,
			},
		}

	case "ping":
		if isNotification {
			return nil
		}
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		defs := make([]mcpToolDef, 0, len(s.tools))
		for _, t := range s.tools {
			defs = append(defs, t.Def)
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": defs},
		}

	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}
		}
		tool, ok := s.byName[p.Name]
		if !ok {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", p.Name)},
			}
		}
		if p.Arguments == nil {
			p.Arguments = map[string]any{}
		}
		text, isErr := tool.Handler(ctx, p.Arguments)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": text},
				},
				"isError": isErr,
			},
		}

	case "resources/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"resources": s.listResources(ctx)},
		}

	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.URI) == "" {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "resources/read requires uri"},
			}
		}
		content, mime, err := s.readResource(ctx, strings.TrimSpace(p.URI))
		if err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32002, Message: err.Error()},
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"contents": []map[string]any{
					{
						"uri":      strings.TrimSpace(p.URI),
						"mimeType": mime,
						"text":     content,
					},
				},
			},
		}

	default:
		if isNotification {
			return nil
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *MCPServer) listResources(ctx context.Context) []map[string]any {
	res := []map[string]any{
		{
			"uri":         "reartex://docs/api",
			"name":        "REartex External Brain & RE API Manual",
			"description": "Complete REartex API workflow, canonical Execution Flow schema, enums, and evidence_ref provenance rules (Markdown).",
			"mimeType":    "text/markdown",
		},
		{
			"uri":         "reartex://docs/openapi",
			"name":        "REartex OpenAPI 3.1.0 Spec",
			"description": "Machine-readable OpenAPI 3.1.0 specification of REartex External Brain and RE endpoints.",
			"mimeType":    "application/json",
		},
	}
	if status, raw, err := s.client.Do(ctx, http.MethodGet, "/api/skills", nil, 8*time.Second); err == nil && status == http.StatusOK {
		var list []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if json.Unmarshal(raw, &list) != nil {
			var wrap struct {
				Skills []struct {
					Name        string `json:"name"`
					Description string `json:"description"`
				} `json:"skills"`
			}
			if json.Unmarshal(raw, &wrap) == nil {
				list = wrap.Skills
			}
		}
		for _, sk := range list {
			nm := strings.TrimSpace(sk.Name)
			if nm == "" {
				continue
			}
			res = append(res, map[string]any{
				"uri":         "reartex://skills/" + nm,
				"name":        "Skill: " + nm,
				"description": sk.Description,
				"mimeType":    "text/markdown",
			})
		}
	}
	return res
}

func (s *MCPServer) readResource(ctx context.Context, uri string) (string, string, error) {
	switch {
	case uri == "reartex://docs/api":
		status, raw, err := s.client.Do(ctx, http.MethodGet, "/api/brain/docs", nil, 15*time.Second)
		if err != nil {
			return "", "", err
		}
		if status >= 400 {
			return "", "", fmt.Errorf("HTTP %d reading /api/brain/docs: %s", status, strings.TrimSpace(string(raw)))
		}
		return string(raw), "text/markdown", nil

	case uri == "reartex://docs/openapi":
		status, raw, err := s.client.Do(ctx, http.MethodGet, "/api/openapi.json", nil, 15*time.Second)
		if err != nil {
			return "", "", err
		}
		if status >= 400 {
			return "", "", fmt.Errorf("HTTP %d reading /api/openapi.json: %s", status, strings.TrimSpace(string(raw)))
		}
		return string(raw), "application/json", nil

	case strings.HasPrefix(uri, "reartex://skills/"):
		rest := strings.TrimPrefix(uri, "reartex://skills/")
		parts := strings.SplitN(rest, "/", 2)
		skillName := strings.TrimSpace(parts[0])
		filePath := "SKILL.md"
		if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
			filePath = strings.TrimSpace(parts[1])
		}
		if skillName == "" {
			return "", "", fmt.Errorf("missing skill name in %q", uri)
		}
		apiPath := fmt.Sprintf("/api/skills/%s/files/%s", url.PathEscape(skillName), filePath)
		status, raw, err := s.client.Do(ctx, http.MethodGet, apiPath, nil, 15*time.Second)
		if err != nil {
			return "", "", err
		}
		if status >= 400 {
			return "", "", fmt.Errorf("HTTP %d reading skill %s: %s", status, skillName, strings.TrimSpace(string(raw)))
		}
		var env struct {
			Content string `json:"content"`
		}
		if json.Unmarshal(raw, &env) == nil && env.Content != "" {
			return env.Content, "text/markdown", nil
		}
		return string(raw), "text/markdown", nil

	default:
		return "", "", fmt.Errorf("unknown resource URI: %s", uri)
	}
}
