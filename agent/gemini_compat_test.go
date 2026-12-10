package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGeminiSSEAndThoughtSignatureShim(t *testing.T) {
	// Stream TWO separate tool calls across TWO separate SSE chunks (without "index"),
	// verifying they receive distinct indices 0 and 1 instead of colliding on index 0!
	sseIn := strings.Join([]string{
		`data: {"choices":[{"delta":{"role":"assistant","tool_calls":[{"extra_content":{"google":{"thought_signature":"SIG_ABC_123"}},"function":{"arguments":"{\"id\":11}","name":"node_detail"},"id":"call_999","type":"function"}]},"index":0}]}`,
		`data: {"choices":[{"delta":{"tool_calls":[{"extra_content":{"google":{"thought_signature":"SIG_DEF_456"}},"function":{"arguments":"{\"id\":16}","name":"node_detail"},"id":"call_1000","type":"function"}]},"index":0}]}`,
		``,
		`data: {"choices":[{"delta":{"role":"assistant"},"finish_reason":"stop","index":0}]}`,
		`data: [DONE]`,
		``,
	}, "\n")

	pr, pw := io.Pipe()
	go rewriteGeminiSSEStream(strings.NewReader(sseIn), pw)
	outBytes, err := io.ReadAll(pr)
	if err != nil {
		t.Fatalf("rewriteGeminiSSEStream failed: %v", err)
	}
	outStr := string(outBytes)
	if !strings.Contains(outStr, `"id":"call_999","index":0`) && !strings.Contains(outStr, `"index":0,"type":"function"`) {
		t.Fatalf("expected index:0 on first tool_call, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, `"id":"call_1000","index":1`) && !strings.Contains(outStr, `"index":1,"type":"function"`) {
		t.Fatalf("expected index:1 on second streamed tool_call across chunks, got:\n%s", outStr)
	}
	if !strings.Contains(outStr, `"finish_reason":"tool_calls"`) {
		t.Fatalf("expected finish_reason rewritten from stop to tool_calls, got:\n%s", outStr)
	}

	// Verify Turn-2 request injection restores extra_content.google.thought_signature
	turn2Req := `{"model":"gemini-3-flash-preview","messages":[{"role":"user","content":"go"},{"role":"assistant","tool_calls":[{"id":"call_999","type":"function","function":{"name":"node_detail","arguments":"{\"id\":11}"}}]},{"role":"tool","tool_call_id":"call_999","content":"{}"}]}`
	patched := injectGeminiThoughtSignatures([]byte(turn2Req))
	if !bytes.Contains(patched, []byte(`"thought_signature":"SIG_ABC_123"`)) {
		t.Fatalf("expected cached thought_signature re-injected into Turn-2 request, got:\n%s", string(patched))
	}
	var valid map[string]any
	if err := json.Unmarshal(patched, &valid); err != nil {
		t.Fatalf("patched JSON invalid: %v", err)
	}

	// Verify transient 429 burst vs PerDay quota disambiguation
	hdr := make(http.Header)
	burst429 := []byte(`[{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}]`)
	normBurst := normalizeGemini429Body(burst429, hdr)
	if bytes.Contains(normBurst, []byte("quota")) || hdr.Get("Retry-After") != "5" {
		t.Fatalf("expected transient 429 burst rewritten without quota keyword + Retry-After=5, got: %s (hdr=%v)", string(normBurst), hdr)
	}
	daily429 := []byte(`[{"error":{"code":429,"message":"You exceeded your current quota","details":[{"quotaId":"GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]}}]`)
	normDaily := normalizeGemini429Body(daily429, make(http.Header))
	if !bytes.Contains(normDaily, []byte("exceeded your current quota")) {
		t.Fatalf("expected PerDay quota 429 left intact for pool failover, got: %s", string(normDaily))
	}
}
