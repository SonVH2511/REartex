package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/re"
)

var mdJSONFenceRe = regexp.MustCompile("(?s)```json\\s*(\\{.*?\\})\\s*```")

func extractFlowJSONBlockFromMarkdown(t *testing.T, sourceName, md string) []byte {
	t.Helper()
	matches := mdJSONFenceRe.FindAllStringSubmatch(md, -1)
	for _, m := range matches {
		if strings.Contains(m[1], `"stages"`) && strings.Contains(m[1], `"edges"`) {
			return []byte(m[1])
		}
	}
	t.Fatalf("no FlowGraph ```json``` block found in %s", sourceName)
	return nil
}

func validateSelfContainedFlowExample(t *testing.T, sourceName string, raw []byte) {
	t.Helper()
	fg, warnings, err := re.ParseAndNormalizeFlowGraphJSON(raw)
	if err != nil {
		t.Fatalf("%s flow example failed ParseAndNormalizeFlowGraphJSON: %v", sourceName, err)
	}
	if len(warnings) != 0 {
		t.Fatalf("%s flow example must produce 0 normalization warnings, got %v", sourceName, warnings)
	}
	if len(fg.Stages) < 2 || len(fg.Edges) < 1 {
		t.Fatalf("%s flow example must declare >=2 stages and >=1 edge, got %d/%d", sourceName, len(fg.Stages), len(fg.Edges))
	}
	stageIDs := map[string]bool{}
	for _, st := range fg.Stages {
		if st.ID == "" || st.Title == "" {
			t.Fatalf("%s stage missing id/title: %+v", sourceName, st)
		}
		stageIDs[st.ID] = true
	}
	for _, ed := range fg.Edges {
		if !stageIDs[ed.From] || !stageIDs[ed.To] {
			t.Fatalf("%s edge %s->%s references undeclared stage id (declared: %v)", sourceName, ed.From, ed.To, stageIDs)
		}
	}
}

func TestBrainDocs_OpenAPI_FlowExamples_AndSkillDiscovery(t *testing.T) {
	s := &Server{
		skillDir: filepath.Join("..", "skills"),
	}

	// 1. Markdown docs (default) + verbatim flow JSON block validation
	wMD := httptest.NewRecorder()
	s.brainDocs(wMD, httptest.NewRequest(http.MethodGet, "/api/brain/docs", nil))
	if wMD.Code != http.StatusOK || !strings.Contains(wMD.Header().Get("Content-Type"), "text/markdown") {
		t.Fatalf("GET /api/brain/docs status=%d ct=%q", wMD.Code, wMD.Header().Get("Content-Type"))
	}
	md := wMD.Body.String()
	for _, want := range []string{
		"reartex-mcp",
		"reartex_get_activity",
		"PUT /api/tasks/{id}/re/flow?strict=1",
		"re-artex-api",
		"evidence_refs",
		"branch_real",
		"keep_paused",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("brainDocs markdown missing %q", want)
		}
	}
	validateSelfContainedFlowExample(t, "GET /api/brain/docs", extractFlowJSONBlockFromMarkdown(t, "GET /api/brain/docs", md))

	// 2. Published skill skills/re-artex-api/SKILL.md verbatim flow JSON block validation
	skillBytes, err := os.ReadFile(filepath.Join("..", "skills", "re-artex-api", "SKILL.md"))
	if err != nil {
		t.Fatalf("read skills/re-artex-api/SKILL.md: %v", err)
	}
	validateSelfContainedFlowExample(t, "skills/re-artex-api/SKILL.md", extractFlowJSONBlockFromMarkdown(t, "skills/re-artex-api/SKILL.md", string(skillBytes)))

	// 3. JSON catalog + flow_example validation
	wJSON := httptest.NewRecorder()
	s.brainDocs(wJSON, httptest.NewRequest(http.MethodGet, "/api/brain/docs?format=json", nil))
	if wJSON.Code != http.StatusOK {
		t.Fatalf("GET /api/brain/docs?format=json status=%d", wJSON.Code)
	}
	var cat struct {
		DocsURL     string                `json:"docs_url"`
		OpenAPIURL  string                `json:"openapi_url"`
		Enums       map[string][]string   `json:"enums"`
		FlowExample json.RawMessage       `json:"flow_example"`
		Endpoints   []brainAPIEndpointDoc `json:"endpoints"`
	}
	if err := json.Unmarshal(wJSON.Body.Bytes(), &cat); err != nil {
		t.Fatalf("decode docs json: %v", err)
	}
	if cat.DocsURL != "/api/brain/docs" || cat.OpenAPIURL != "/api/openapi.json" || len(cat.Endpoints) < 25 {
		t.Fatalf("unexpected docs catalog: docs=%q openapi=%q endpoints=%d", cat.DocsURL, cat.OpenAPIURL, len(cat.Endpoints))
	}
	if len(cat.Enums["flow_stage_kind"]) != 9 || len(cat.Enums["flow_edge_kind"]) != 7 {
		t.Fatalf("unexpected flow kind enums: %+v", cat.Enums)
	}
	validateSelfContainedFlowExample(t, "GET /api/brain/docs?format=json flow_example", cat.FlowExample)

	// 4. OpenAPI 3.1.0 spec: EVERY requestBody has schema.properties, EVERY operation has response schema!
	wOA := httptest.NewRecorder()
	s.brainOpenAPI(wOA, httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil))
	if wOA.Code != http.StatusOK {
		t.Fatalf("GET /api/openapi.json status=%d", wOA.Code)
	}
	var oa map[string]any
	if err := json.Unmarshal(wOA.Body.Bytes(), &oa); err != nil {
		t.Fatalf("decode openapi json: %v", err)
	}
	if oa["openapi"] != "3.1.0" {
		t.Fatalf("expected openapi 3.1.0, got %v", oa["openapi"])
	}
	paths, _ := oa["paths"].(map[string]any)
	for _, wantPath := range []string{
		"/api/brain/docs",
		"/api/tasks/{id}/brain/handoff",
		"/api/tasks/{id}/brain/intents",
		"/api/tasks/{id}/brain/intents/{iid}",
		"/api/tasks/{id}/brain/activity",
		"/api/tasks/{id}/brain/activity/{aid}",
		"/api/tasks/{id}/brain/facts",
		"/api/tasks/{id}/brain/findings",
		"/api/tasks/{id}/re/flow",
		"/api/tasks/{id}/re/solve",
		"/api/tasks/{id}/re/solve/jobs",
		"/api/tasks/{id}/re/annotations",
		"/api/tasks/{id}/re/artifacts/{aid}/import",
	} {
		if _, ok := paths[wantPath]; !ok {
			t.Errorf("openapi.json missing path %q", wantPath)
		}
	}

	opCount := 0
	reqBodyCount := 0
	for p, itemAny := range paths {
		item, _ := itemAny.(map[string]any)
		for method, opAny := range item {
			op, ok := opAny.(map[string]any)
			if !ok {
				continue
			}
			opCount++
			if rb, hasRB := op["requestBody"].(map[string]any); hasRB {
				reqBodyCount++
				content, _ := rb["content"].(map[string]any)
				appJSON, _ := content["application/json"].(map[string]any)
				schema, _ := appJSON["schema"].(map[string]any)
				if schema["type"] != "object" {
					t.Errorf("%s %s requestBody schema missing type=object: %+v", method, p, schema)
				}
				props, hasProps := schema["properties"].(map[string]any)
				if !hasProps {
					t.Errorf("%s %s requestBody missing schema.properties", method, p)
				}
				// Verify every non-cancel body defines at least 1 typed property and valid example
				if !strings.HasSuffix(p, "/cancel") && len(props) == 0 {
					t.Errorf("%s %s requestBody schema.properties is empty", method, p)
				}
				if ex, hasEx := appJSON["example"].(map[string]any); hasEx {
					for ek, ev := range ex {
						if sVal, ok := ev.(string); ok && strings.Contains(sVal, "int64 (") {
							t.Errorf("%s %s example.%s contains type hint string %q instead of valid value", method, p, ek, sVal)
						}
					}
					if p == "/api/tasks/{id}/re/flow" {
						exRaw, _ := json.Marshal(ex)
						validateSelfContainedFlowExample(t, "openapi PUT /re/flow example", exRaw)
					}
				}
			}
			resps, _ := op["responses"].(map[string]any)
			hasSuccessSchema := false
			for _, code := range []string{"200", "201"} {
				rObj, ok := resps[code].(map[string]any)
				if !ok {
					continue
				}
				content, _ := rObj["content"].(map[string]any)
				for _, mediaAny := range content {
					media, _ := mediaAny.(map[string]any)
					if sc, ok := media["schema"].(map[string]any); ok && len(sc) > 0 {
						hasSuccessSchema = true
					}
				}
			}
			if !hasSuccessSchema {
				t.Errorf("%s %s missing 200/201 response content schema in OpenAPI spec", method, p)
			}
		}
	}
	if opCount < 30 || reqBodyCount < 14 {
		t.Fatalf("expected >=30 operations and >=14 request bodies, got ops=%d reqBodies=%d", opCount, reqBodyCount)
	}

	// 5. skills/re-artex-api/SKILL.md is automatically listed in RE handoff skills
	reSkills := s.listHandoffSkills(re.DomainRE)
	foundSkill := false
	for _, sk := range reSkills {
		if sk.Name == "re-artex-api" && sk.APIPath == "/api/skills/re-artex-api/files/SKILL.md" {
			foundSkill = true
			break
		}
	}
	if !foundSkill {
		t.Fatalf("expected re-artex-api to be auto-listed in RE handoff skills, got %+v", reSkills)
	}

	// 6. /api/brain/docs & /api/openapi.json remain protected by requireAuth (401 without token)
	protected := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, p := range []string{"/api/brain/docs", "/api/openapi.json"} {
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without token returned %d, want 401", p, rec.Code)
		}
	}
}
