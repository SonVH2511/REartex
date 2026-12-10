package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
)

// geminiThoughtSigCache stores tool_call_id -> raw extra_content JSON emitted by
// Google's OpenAI-compatible Gemini 3.x / 4.x thinking endpoints
// (generativelanguage.googleapis.com/v1beta/openai), which require every replayed
// assistant tool_call in multi-turn conversations to echo back its original
// extra_content.google.thought_signature or fail with HTTP 400.
var geminiThoughtSigCache sync.Map // map[string]json.RawMessage

func isGoogleOpenAIEndpoint(baseURL string) bool {
	u := strings.ToLower(strings.TrimSpace(baseURL))
	return strings.Contains(u, "generativelanguage.googleapis.com") ||
		strings.Contains(u, "aiplatform.googleapis.com")
}

// geminiOpenAITransport fixes three wire incompatibilities in Google's
// /v1beta/openai endpoint for Gemini 3.x / 4.x thinking models:
//  1. Multi-turn thought_signature preservation: caches extra_content per
//     tool_call.id on responses and re-attaches it onto assistant tool_calls on
//     subsequent requests.
//  2. Stateful SSE streaming tool_calls normalization: assigns monotonically
//     increasing "index" values across distinct tool_call IDs streamed in separate
//     SSE frames (preventing JSON argument concatenation) and rewrites terminal
//     finish_reason="stop" to "tool_calls" when tool_calls were emitted.
//  3. Transient 429 vs Daily-Quota 429 disambiguation: Google returns generic
//     "Resource has been exhausted (e.g. check quota)." on short RPM/server bursts
//     without PerDay QuotaFailure details, which downstream SDKs misclassify as
//     hard HTTP 402 billing exhaustion (tripping all pool breakers immediately).
//     Only genuine PerDay exhaustion keeps the quota marker; transient 429 bursts
//     are normalized to standard rate-limit wording with Retry-After so the SDK
//     backs off cleanly.
type geminiOpenAITransport struct {
	base http.RoundTripper
}

func (t *geminiOpenAITransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.Method == http.MethodPost && strings.Contains(req.URL.Path, "/chat/completions") {
		if rawBody, err := io.ReadAll(req.Body); err == nil {
			_ = req.Body.Close()
			patched := injectGeminiThoughtSignatures(rawBody)
			req.Body = io.NopCloser(bytes.NewReader(patched))
			req.ContentLength = int64(len(patched))
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(patched)), nil
			}
		}
	}

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		rawErr, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr == nil {
			normalized := normalizeGemini429Body(rawErr, resp.Header)
			resp.Body = io.NopCloser(bytes.NewReader(normalized))
			resp.ContentLength = int64(len(normalized))
		} else {
			resp.Body = io.NopCloser(bytes.NewReader(rawErr))
		}
		return resp, nil
	}

	if resp.StatusCode != http.StatusOK {
		return resp, err
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		pr, pw := io.Pipe()
		origBody := resp.Body
		go func() {
			defer origBody.Close()
			rewriteGeminiSSEStream(origBody, pw)
		}()
		resp.Body = pr
		resp.ContentLength = -1
		return resp, nil
	}

	// Non-streaming JSON response
	rawResp, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr == nil {
		captureGeminiJSONThoughtSignatures(rawResp)
	}
	resp.Body = io.NopCloser(bytes.NewReader(rawResp))
	resp.ContentLength = int64(len(rawResp))
	return resp, nil
}

// normalizeGemini429Body preserves quota-exhaustion markers ONLY when Google's
// QuotaFailure details explicitly report a PerDay limit (so the LLM pool fails
// over immediately to the next key). For transient RPM / burst 429 responses
// ("Resource has been exhausted (e.g. check quota)." without PerDay violation),
// it rewrites the wording so the OpenAI client retries with backoff instead of
// misclassifying the error as HTTP 402 hard billing exhaustion.
func normalizeGemini429Body(rawErr []byte, hdr http.Header) []byte {
	if bytes.Contains(rawErr, []byte("PerDay")) || bytes.Contains(rawErr, []byte("GenerateRequestsPerDay")) {
		return rawErr
	}
	if hdr != nil && hdr.Get("Retry-After") == "" {
		hdr.Set("Retry-After", "5")
	}
	s := string(rawErr)
	s = strings.ReplaceAll(s, "Resource has been exhausted (e.g. check quota).", "Rate limit temporarily reached (RPM or burst); retry after backoff.")
	s = strings.ReplaceAll(s, "You exceeded your current quota, please check your plan and billing details.", "Rate limit temporarily reached (RPM or burst); retry after backoff.")
	s = strings.ReplaceAll(s, "RESOURCE_EXHAUSTED", "RATE_LIMIT_EXCEEDED")
	return []byte(s)
}

func injectGeminiThoughtSignatures(rawReq []byte) []byte {
	var doc map[string]any
	if err := json.Unmarshal(rawReq, &doc); err != nil {
		return rawReq
	}
	changed := false
	// Google's strict ProtoJSON /v1beta/openai parser rejects Anthropic/OpenAI-ext
	// top-level "thinking" objects (e.g. {"thinking":{"type":"disabled"}} sent by
	// background compaction) with HTTP 400 Unknown name "thinking".
	if _, hasThinking := doc["thinking"]; hasThinking {
		delete(doc, "thinking")
		changed = true
	}
	msgs, ok := doc["messages"].([]any)
	if !ok {
		if !changed {
			return rawReq
		}
		if out, err := json.Marshal(doc); err == nil {
			return out
		}
		return rawReq
	}
	for _, mAny := range msgs {
		m, ok := mAny.(map[string]any)
		if !ok || m["role"] != "assistant" {
			continue
		}
		tcs, ok := m["tool_calls"].([]any)
		if !ok {
			continue
		}
		for _, tcAny := range tcs {
			tc, ok := tcAny.(map[string]any)
			if !ok {
				continue
			}
			if _, has := tc["extra_content"]; has {
				continue
			}
			id, _ := tc["id"].(string)
			if id != "" {
				if cached, ok := geminiThoughtSigCache.Load(id); ok {
					tc["extra_content"] = cached.(json.RawMessage)
					changed = true
					continue
				}
			}
			// Fallback validator bypass documented by Google when a session resumes across restarts
			tc["extra_content"] = json.RawMessage(`{"google":{"thought_signature":"skip_thought_signature_validator"}}`)
			changed = true
		}
	}
	if !changed {
		return rawReq
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return rawReq
	}
	return out
}

func captureGeminiJSONThoughtSignatures(rawResp []byte) {
	var doc struct {
		Choices []struct {
			Message struct {
				ToolCalls []struct {
					ID           string          `json:"id"`
					ExtraContent json.RawMessage `json:"extra_content"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(rawResp, &doc) != nil {
		return
	}
	for _, ch := range doc.Choices {
		for _, tc := range ch.Message.ToolCalls {
			if tc.ID != "" && len(tc.ExtraContent) > 0 && string(tc.ExtraContent) != "null" {
				geminiThoughtSigCache.Store(tc.ID, tc.ExtraContent)
			}
		}
	}
}

type geminiSSEStreamState struct {
	sawToolCalls bool
	nextToolIdx  int
	toolIDToIdx  map[string]int
}

func rewriteGeminiSSEStream(src io.Reader, dst *io.PipeWriter) {
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	st := &geminiSSEStreamState{
		toolIDToIdx: make(map[string]int),
	}

	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.HasPrefix(line, []byte("data:")) {
			_, _ = dst.Write(line)
			_, _ = dst.Write([]byte("\n"))
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			_, _ = dst.Write(line)
			_, _ = dst.Write([]byte("\n"))
			continue
		}
		rewritten := patchGeminiSSEChunk(payload, st)
		_, _ = dst.Write([]byte("data: "))
		_, _ = dst.Write(rewritten)
		_, _ = dst.Write([]byte("\n"))
	}
	if err := sc.Err(); err != nil {
		_ = dst.CloseWithError(err)
		return
	}
	_ = dst.Close()
}

func patchGeminiSSEChunk(payload []byte, st *geminiSSEStreamState) []byte {
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		return payload
	}
	choices, ok := doc["choices"].([]any)
	if !ok || len(choices) == 0 {
		return payload
	}
	changed := false
	for _, cAny := range choices {
		ch, ok := cAny.(map[string]any)
		if !ok {
			continue
		}
		if delta, ok := ch["delta"].(map[string]any); ok {
			if tcs, ok := delta["tool_calls"].([]any); ok && len(tcs) > 0 {
				st.sawToolCalls = true
				for _, tcAny := range tcs {
					tc, ok := tcAny.(map[string]any)
					if !ok {
						continue
					}
					id, _ := tc["id"].(string)
					if rawIdx, hasIdx := tc["index"]; hasIdx && rawIdx != nil {
						if fIdx, okNum := rawIdx.(float64); okNum {
							idx := int(fIdx)
							if idx >= st.nextToolIdx {
								st.nextToolIdx = idx + 1
							}
							if id != "" {
								st.toolIDToIdx[id] = idx
							}
						}
					} else {
						var assigned int
						if id != "" {
							if prev, seen := st.toolIDToIdx[id]; seen {
								assigned = prev
							} else {
								assigned = st.nextToolIdx
								st.nextToolIdx++
								st.toolIDToIdx[id] = assigned
							}
						} else {
							assigned = st.nextToolIdx - 1
							if assigned < 0 {
								assigned = 0
							}
						}
						tc["index"] = assigned
						changed = true
					}
					if id != "" {
						if ec, hasEC := tc["extra_content"]; hasEC && ec != nil {
							if rawEC, mErr := json.Marshal(ec); mErr == nil {
								geminiThoughtSigCache.Store(id, json.RawMessage(rawEC))
							}
						}
					}
				}
			}
		}
		if st.sawToolCalls && ch["finish_reason"] == "stop" {
			ch["finish_reason"] = "tool_calls"
			changed = true
		}
	}
	if !changed {
		return payload
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return payload
	}
	return out
}
