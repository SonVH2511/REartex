package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

var serverToolUseSeq atomic.Uint64

func newServerToolUseID(prefix string) string {
	seq := serverToolUseSeq.Add(1)
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = "srv"
	}
	return fmt.Sprintf("srv-%s-%d-%d", p, time.Now().UTC().UnixNano(), seq)
}

func stampExecutionOrigin(raw json.RawMessage, origin string) json.RawMessage {
	merged := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &merged)
	}
	merged["execution_origin"] = origin
	out, err := json.Marshal(merged)
	if err != nil {
		return raw
	}
	return out
}

// activityExecutionOrigin classifies whether a recorded tool_result activity was
// executed by the REartex backend itself or self-reported by an external worker.
func activityExecutionOrigin(a db.Activity) string {
	if len(a.Metadata) > 0 {
		var m map[string]any
		if json.Unmarshal(a.Metadata, &m) == nil {
			if raw, ok := m["execution_origin"].(string); ok {
				switch strings.ToLower(strings.TrimSpace(raw)) {
				case re.ExecOriginBackend:
					return re.ExecOriginBackend
				case re.ExecOriginExternal:
					return re.ExecOriginExternal
				}
			}
		}
	}
	// Legacy activities written before execution_origin stamping:
	// server/engine tool executions populate ToolUseID or known backend tool names.
	if strings.TrimSpace(a.ToolUseID) != "" {
		return re.ExecOriginBackend
	}
	tool := strings.ToLower(strings.TrimSpace(a.Tool))
	if tool == "re_python_solve" || strings.HasPrefix(tool, "re_analyze_") || tool == "re_ti_lookup" {
		return re.ExecOriginBackend
	}
	return re.ExecOriginExternal
}

type handoffSkillEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	APIPath     string `json:"api_path"`
}

func (s *Server) listHandoffSkills(domain string) []handoffSkillEntry {
	out := []handoffSkillEntry{}
	if strings.TrimSpace(s.skillDir) == "" {
		return out
	}
	reg, err := loadSkillsConfined(s.skillDir)
	if err != nil || reg == nil {
		return out
	}
	isRE := re.NormalizeDomain(domain) == re.DomainRE
	for _, sk := range reg.List() {
		name := strings.TrimSpace(sk.Name)
		if name == "" && sk.Dir != "" {
			name = filepath.Base(sk.Dir)
		}
		if name == "" {
			continue
		}
		dirName := name
		if sk.Dir != "" {
			dirName = filepath.Base(sk.Dir)
		}
		if isRE {
			low := strings.ToLower(dirName)
			if !strings.HasPrefix(low, "re-") && !strings.HasPrefix(low, "malware-") && low != "threat-intelligence" && low != "patch-diff" && low != "edr-bypass-re" {
				continue
			}
		}
		out = append(out, handoffSkillEntry{
			Name:        dirName,
			Description: sk.Description,
			APIPath:     "/api/skills/" + dirName + "/files/SKILL.md",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// reGetSolverEnv exposes the truthfully probed Python solver backend packages.
// GET /api/tasks/{id}/re/solver-env[?refresh=1]
func (s *Server) reGetSolverEnv(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	refresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")
	var env re.PythonSolverEnv
	if refresh {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		env = re.ProbePythonSolverEnv(ctx)
	} else {
		env = re.CachedPythonSolverEnv()
	}
	netPol := t.REProfile.Normalized().NetworkPolicy
	iso := re.DiagnosePythonSolverIsolation(netPol)
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":   taskID,
		"summary":   env.Summary(),
		"env":       env,
		"isolation": iso,
	})
}

type handoffFact struct {
	ID                   int64  `json:"id"`
	State                string `json:"state"`
	FactType             string `json:"fact_type"`
	Tier                 string `json:"tier"`
	Confidence           string `json:"confidence,omitempty"`
	Source               string `json:"source,omitempty"`
	Provenance           string `json:"provenance,omitempty"`
	ExecutionOrigin      string `json:"execution_origin,omitempty"`
	ProvenanceActivityID int64  `json:"provenance_activity_id,omitempty"`
	FromIntent           int64  `json:"from_intent,omitempty"`
	Summary              string `json:"summary"`
	Detail               string `json:"detail,omitempty"`
	Evidence             string `json:"evidence,omitempty"`
	Scope                any    `json:"scope,omitempty"`
	Structured           any    `json:"structured,omitempty"`
	ModelRef             string `json:"model_ref,omitempty"`
	ProvenanceNote       string `json:"provenance_note,omitempty"`
}

type handoffIntent struct {
	ID        int64  `json:"id"`
	State     string `json:"state"`
	Summary   string `json:"summary"`
	Rationale string `json:"rationale,omitempty"`
}

type handoffGoal struct {
	ID    int64  `json:"id"`
	State string `json:"state"`
	Text  string `json:"text"`
}

type handoffFinding struct {
	ID          int64  `json:"id"`
	FindingID   int64  `json:"finding_id,omitempty"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
	State       string `json:"state"`
	Severity    string `json:"severity,omitempty"`
	Name        string `json:"name"`
	Summary     string `json:"summary,omitempty"`
}

type handoffArtifact struct {
	ID       int64  `json:"id"`
	Filename string `json:"filename"`
	Role     string `json:"role,omitempty"`
	Size     int64  `json:"size"`
	Format   string `json:"format,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Bits     int    `json:"bits,omitempty"`
	SHA256   string `json:"sha256"`
}

type handoffSymbolBrief struct {
	VA          string `json:"va,omitempty"`
	Name        string `json:"name"`
	Kind        string `json:"kind,omitempty"`
	OriginClass string `json:"origin_class,omitempty"`
	Annotated   bool   `json:"annotated,omitempty"`
}

type handoffSymbolSummary struct {
	ArtifactID int64                `json:"artifact_id"`
	Filename   string               `json:"filename"`
	Total      int                  `json:"total"`
	Sample     []handoffSymbolBrief `json:"sample"`
}

type handoffAnnotation struct {
	ID          int64  `json:"id"`
	ArtifactID  int64  `json:"artifact_id"`
	VA          string `json:"va,omitempty"`
	Status      string `json:"status"`
	RenamedTo   string `json:"renamed_to,omitempty"`
	Label       string `json:"label,omitempty"`
	Comment     string `json:"comment"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

type handoffFlowStage struct {
	ID         string `json:"id"`
	Kind       string `json:"kind,omitempty"`
	Status     string `json:"status,omitempty"`
	Title      string `json:"title"`
	ArtifactID int64  `json:"artifact_id,omitempty"`
	VA         string `json:"va,omitempty"`
	SymbolName string `json:"symbol_name,omitempty"`
}

type handoffFlowEdge struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Kind   string `json:"kind,omitempty"`
	Status string `json:"status,omitempty"`
	Label  string `json:"label,omitempty"`
}

type handoffFlowSummary struct {
	Title                 string             `json:"title"`
	SummaryBar            string             `json:"summary_bar,omitempty"`
	UpdatedAt             time.Time          `json:"updated_at,omitempty"`
	TotalConfirmedStages  int                `json:"total_confirmed_stages"`
	BackedConfirmedStages int                `json:"backed_confirmed_stages"`
	TotalConfirmedEdges   int                `json:"total_confirmed_edges"`
	BackedConfirmedEdges  int                `json:"backed_confirmed_edges"`
	IsLegacy              bool               `json:"is_legacy"`
	Stages                []handoffFlowStage `json:"stages"`
	Edges                 []handoffFlowEdge  `json:"edges"`
}

type handoffIntelSource struct {
	ID            int64  `json:"id"`
	EvidenceRef   string `json:"evidence_ref"`
	Title         string `json:"title"`
	Publisher     string `json:"publisher"`
	URL           string `json:"url,omitempty"`
	SourceType    string `json:"source_type,omitempty"`
	OriginType    string `json:"origin_type"`
	AccessStatus  string `json:"access_status"`
	PublishedAt   string `json:"published_at,omitempty"`
	CitedSourceID *int64 `json:"cited_source_id,omitempty"`
}

type handoffIntelClaim struct {
	ID                          int64  `json:"id"`
	EvidenceRef                 string `json:"evidence_ref"`
	Statement                   string `json:"statement"`
	Confidence                  string `json:"confidence"`
	Category                    string `json:"category"`
	IndependentObservationCount int    `json:"independent_observation_count"`
}

type handoffTILookup struct {
	ID            int64    `json:"id"`
	Defanged      string   `json:"defanged"`
	IndicatorType string   `json:"indicator_type"`
	AnyHit        bool     `json:"any_hit"`
	Families      []string `json:"families,omitempty"`
	QueriedAt     string   `json:"queried_at,omitempty"`
}

type handoffPayload struct {
	GeneratedAt     time.Time              `json:"generated_at"`
	TaskID          int64                  `json:"task_id"`
	Name            string                 `json:"name"`
	Domain          string                 `json:"domain"`
	Status          string                 `json:"status"`
	StoredStatus    string                 `json:"stored_status"`
	Paused          bool                   `json:"paused"`
	Goal            string                 `json:"goal"`
	DocsURL         string                 `json:"docs_url,omitempty"`
	OpenAPIURL      string                 `json:"openapi_url,omitempty"`
	OriginFactID    int64                  `json:"origin_fact_id"`
	ResumeRules     []string               `json:"resume_rules"`
	Goals           []handoffGoal          `json:"goals"`
	OpenIntents     []handoffIntent        `json:"open_intents"`
	DoneIntents     []handoffIntent        `json:"done_intents"`
	InactiveIntents []handoffIntent        `json:"inactive_intents"`
	MathModels      []handoffFact          `json:"math_models"`
	Milestones      []handoffFact          `json:"milestones"`
	DeadEnds        []handoffFact          `json:"dead_ends"`
	Facts           []handoffFact          `json:"facts"`
	Findings        []handoffFinding       `json:"findings"`
	Artifacts       []handoffArtifact      `json:"artifacts"`
	SymbolSummaries []handoffSymbolSummary `json:"symbol_summaries"`
	Annotations     []handoffAnnotation    `json:"annotations"`
	FlowGraph       *handoffFlowSummary    `json:"flow_graph,omitempty"`
	IntelSources    []handoffIntelSource   `json:"intel_sources,omitempty"`
	IntelClaims     []handoffIntelClaim    `json:"intel_claims,omitempty"`
	TILookups       []handoffTILookup      `json:"ti_lookups,omitempty"`
	Skills          []handoffSkillEntry    `json:"skills"`
	SolverJobs      []re.SolverJob         `json:"solver_jobs,omitempty"`
	SolverEnv       re.PythonSolverEnv     `json:"solver_env"`
	SolverEnvLine   string                 `json:"solver_env_summary"`
	DeobfKits       *re.DeobfKitsInfo      `json:"deobf_kits,omitempty"`
	Pagination      map[string]any         `json:"pagination,omitempty"`
	Counts          map[string]int         `json:"counts"`
}

type handoffNodeBuckets struct {
	Goals           []handoffGoal
	OpenGoalsCount  int
	OpenIntents     []handoffIntent
	DoneIntents     []handoffIntent
	InactiveIntents []handoffIntent
	MathModels      []handoffFact
	Milestones      []handoffFact
	DeadEnds        []handoffFact
	Facts           []handoffFact
	Findings        []handoffFinding
	Pagination      map[string]any
}

type handoffBucketInput struct {
	OriginID            int64
	OriginNode          *db.Node
	PinnedOpenGoals     []*db.Node
	GoalPage            []*db.Node
	PinnedActiveIntents []*db.Node
	IntentPage          []*db.Node
	PinnedTypedFacts    []*db.Node
	FactPage            []*db.Node
	FindingPage         []*db.Node
	HasMoreGoals        bool
	HasMoreIntents      bool
	HasMoreFacts        bool
	HasMoreFindings     bool
	GoalsLimit          int
	IntentsLimit        int
	FactsLimit          int
	FindingsLimit       int
	ActByID             map[int64]db.Activity
	FindingIDByNodeID   map[int64]int64
	FactFrom            map[int64]int64
}

func oldestPagedID(nodes []*db.Node, excludeID int64) int64 {
	var oldest int64
	for _, n := range nodes {
		if n == nil || n.ID <= 0 || n.ID == excludeID {
			continue
		}
		if oldest == 0 || n.ID < oldest {
			oldest = n.ID
		}
	}
	return oldest
}

func buildHandoffNodeBuckets(in handoffBucketInput) handoffNodeBuckets {
	sortAsc := func(slices ...[]*db.Node) []*db.Node {
		cp := make([]*db.Node, 0)
		seen := map[int64]bool{}
		for _, ns := range slices {
			for _, n := range ns {
				if n == nil || seen[n.ID] {
					continue
				}
				seen[n.ID] = true
				cp = append(cp, n)
			}
		}
		sort.Slice(cp, func(i, j int) bool { return cp[i].ID < cp[j].ID })
		return cp
	}

	var originSlice []*db.Node
	if in.OriginNode != nil {
		originSlice = []*db.Node{in.OriginNode}
	}
	sortedGoals := sortAsc(in.PinnedOpenGoals, in.GoalPage)
	sortedIntents := sortAsc(in.PinnedActiveIntents, in.IntentPage)
	sortedFacts := sortAsc(originSlice, in.PinnedTypedFacts, in.FactPage)
	sortedFindings := sortAsc(in.FindingPage)

	strField := func(p map[string]any, keys ...string) string {
		for _, k := range keys {
			if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}

	out := handoffNodeBuckets{
		Goals:           []handoffGoal{},
		OpenIntents:     []handoffIntent{},
		DoneIntents:     []handoffIntent{},
		InactiveIntents: []handoffIntent{},
		MathModels:      []handoffFact{},
		DeadEnds:        []handoffFact{},
		Facts:           []handoffFact{},
		Findings:        []handoffFinding{},
	}

	for _, n := range sortedGoals {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		if n.State == "open" {
			out.OpenGoalsCount++
		}
		out.Goals = append(out.Goals, handoffGoal{
			ID:    n.ID,
			State: n.State,
			Text:  strField(p, "text", "summary", "goal"),
		})
	}
	for _, n := range sortedIntents {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		it := handoffIntent{
			ID:        n.ID,
			State:     n.State,
			Summary:   strField(p, "summary", "text"),
			Rationale: truncateText(strField(p, "rationale"), 240),
		}
		switch strings.ToLower(strings.TrimSpace(n.State)) {
		case "open", "running":
			out.OpenIntents = append(out.OpenIntents, it)
		case "done":
			out.DoneIntents = append(out.DoneIntents, it)
		default:
			// blocked, exhausted, stopped, paused, cancelled, skipped, deleted, etc.
			out.InactiveIntents = append(out.InactiveIntents, it)
		}
	}

	for _, n := range sortedFacts {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		fc := re.ClassifyFactPayload(n.Payload)
		origin := fc.ExecutionOrigin
		tier := fc.Tier
		if a, hasAct := in.ActByID[fc.ProvenanceActivityID]; hasAct {
			actOrig := activityExecutionOrigin(a)
			if actOrig == re.ExecOriginExternal {
				origin = re.ExecOriginExternal
				if tier == re.FactTierVerified {
					tier = re.FactTierExternalReported
				}
			} else if origin == "" {
				origin = actOrig
			}
		}
		ft := fc.FactType
		if ft == "" {
			if n.ID == in.OriginID {
				ft = "origin"
			} else {
				ft = "observation"
			}
		}
		summ := fc.Summary
		if summ == "" {
			summ = truncateText(strField(p, "goal", "detail", "text"), 180)
		}
		hf := handoffFact{
			ID:                   n.ID,
			State:                n.State,
			FactType:             ft,
			Tier:                 tier,
			Confidence:           fc.Confidence,
			Source:               fc.Source,
			Provenance:           fc.Provenance,
			ExecutionOrigin:      origin,
			ProvenanceActivityID: fc.ProvenanceActivityID,
			FromIntent:           in.FactFrom[n.ID],
			Summary:              summ,
			Detail:               strField(p, "detail"),
			Evidence:             truncateText(fc.Evidence, 600),
			Scope:                p["scope"],
			Structured:           p["structured"],
			ModelRef:             strField(p, "model_ref"),
			ProvenanceNote:       fc.ProvenanceNote,
		}
		out.Facts = append(out.Facts, hf)
		switch ft {
		case "math_model":
			out.MathModels = append(out.MathModels, hf)
		case "milestone":
			out.Milestones = append(out.Milestones, hf)
		case "dead_end":
			out.DeadEnds = append(out.DeadEnds, hf)
		}
	}

	for _, n := range sortedFindings {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		fid := n.FindingID
		if fid <= 0 && in.FindingIDByNodeID != nil {
			fid = in.FindingIDByNodeID[n.ID]
		}
		evRef := ""
		if fid > 0 {
			evRef = fmt.Sprintf("finding:%d", fid)
		}
		out.Findings = append(out.Findings, handoffFinding{
			ID:          n.ID,
			FindingID:   fid,
			EvidenceRef: evRef,
			State:       n.State,
			Severity:    strField(p, "severity"),
			Name:        strField(p, "title", "name", "summary"),
			Summary:     truncateText(strField(p, "summary", "detail"), 240),
		})
	}

	goalsLimit := in.GoalsLimit
	if goalsLimit <= 0 {
		goalsLimit = 100
	}
	intentsLimit := in.IntentsLimit
	if intentsLimit <= 0 {
		intentsLimit = 200
	}
	factsLimit := in.FactsLimit
	if factsLimit <= 0 {
		factsLimit = 200
	}
	findingsLimit := in.FindingsLimit
	if findingsLimit <= 0 {
		findingsLimit = 200
	}

	truncated := in.HasMoreGoals || in.HasMoreIntents || in.HasMoreFacts || in.HasMoreFindings
	pag := map[string]any{
		"truncated":          truncated,
		"goals_truncated":    in.HasMoreGoals,
		"intents_truncated":  in.HasMoreIntents,
		"facts_truncated":    in.HasMoreFacts,
		"findings_truncated": in.HasMoreFindings,
	}
	nextQueries := map[string]string{}
	if in.HasMoreGoals {
		if cid := oldestPagedID(in.GoalPage, 0); cid > 0 {
			pag["next_before_goal_id"] = cid
			nextQueries["goals"] = fmt.Sprintf("?before_goal_id=%d&goals_limit=%d", cid, goalsLimit)
		}
	}
	if in.HasMoreIntents {
		if cid := oldestPagedID(in.IntentPage, 0); cid > 0 {
			pag["next_before_intent_id"] = cid
			nextQueries["intents"] = fmt.Sprintf("?before_intent_id=%d&intents_limit=%d", cid, intentsLimit)
		}
	}
	if in.HasMoreFacts {
		if cid := oldestPagedID(in.FactPage, in.OriginID); cid > 0 {
			pag["next_before_fact_id"] = cid
			nextQueries["facts"] = fmt.Sprintf("?before_fact_id=%d&facts_limit=%d", cid, factsLimit)
		}
	}
	if in.HasMoreFindings {
		if cid := oldestPagedID(in.FindingPage, 0); cid > 0 {
			pag["next_before_finding_id"] = cid
			nextQueries["findings"] = fmt.Sprintf("?before_finding_id=%d&findings_limit=%d", cid, findingsLimit)
		}
	}
	if len(nextQueries) > 0 {
		pag["next_queries"] = nextQueries
	}
	out.Pagination = pag
	return out
}

func parsePageLimitParam(r *http.Request, name string, defVal int) int {
	if raw := strings.TrimSpace(r.URL.Query().Get(name)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 1000 {
				n = 1000
			}
			return n
		}
	}
	return defVal
}

func parseBeforeIDParam(r *http.Request, name string) int64 {
	if raw := strings.TrimSpace(r.URL.Query().Get(name)); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// The Coverage tab needs the same record tiers and pagination as handoff, but
// must not trigger runtime probes or assemble a full agent resume package.
func coverageHandoff(taskID, originID int64, status string, arts []re.Artifact, buckets handoffNodeBuckets) map[string]any {
	type fact struct {
		ID       int64  `json:"id"`
		State    string `json:"state"`
		FactType string `json:"fact_type"`
		Tier     string `json:"tier"`
		Summary  string `json:"summary"`
	}
	type artifact struct {
		ID       int64  `json:"id"`
		Filename string `json:"filename"`
	}
	facts := make([]fact, 0, len(buckets.Facts))
	for _, f := range buckets.Facts {
		facts = append(facts, fact{f.ID, f.State, f.FactType, f.Tier, f.Summary})
	}
	files := make([]artifact, 0, len(arts))
	for _, a := range arts {
		files = append(files, artifact{a.ID, a.Filename})
	}
	return map[string]any{
		"task_id": taskID, "origin_fact_id": originID, "status": status, "generated_at": time.Now().UTC(),
		"goals": buckets.Goals, "open_intents": buckets.OpenIntents, "done_intents": buckets.DoneIntents,
		"inactive_intents": buckets.InactiveIntents, "facts": facts, "artifacts": files, "pagination": buckets.Pagination,
	}
}

// brainHandoff serves a single compact, SVG-free resume snapshot so a freshly
// spawned internal or external agent can continue an interrupted task in 1 call.
// Always queries live open goals, active (open/running) intents, origin fact, and
// latest math_model/dead_end facts independently of history page windows so long
// tasks never lose active state or structured models.
// GET /api/tasks/{id}/brain/handoff[?format=json|markdown&facts_limit=200&before_fact_id=0&intents_limit=200&before_intent_id=0&goals_limit=100&before_goal_id=0&findings_limit=200&before_finding_id=0]
func (s *Server) brainHandoff(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}

	goalsLimit := parsePageLimitParam(r, "goals_limit", 100)
	intentsLimit := parsePageLimitParam(r, "intents_limit", 200)
	factsLimit := parsePageLimitParam(r, "facts_limit", 200)
	findingsLimit := parsePageLimitParam(r, "findings_limit", 200)
	beforeGoalID := parseBeforeIDParam(r, "before_goal_id")
	beforeIntentID := parseBeforeIDParam(r, "before_intent_id")
	beforeFactID := parseBeforeIDParam(r, "before_fact_id")
	beforeFindingID := parseBeforeIDParam(r, "before_finding_id")

	coverageOnly := r.URL.Query().Get("view") == "coverage"
	originID, _ := t.Store.OriginFactID()
	var originNode *db.Node
	if originID > 0 {
		originNode, _ = t.Store.GetNode(originID)
	}
	pinnedOpenGoals, _ := t.Store.ListByKindAndStates(db.KindGoal, []string{"open"}, 200)
	pinnedActiveIntents, _ := t.Store.ListByKindAndStates(db.KindIntent, []string{"open", "running"}, 200)
	pinnedTypedFacts, _ := t.Store.ListFactsByTypes([]string{"math_model", "milestone", "dead_end"}, 150)

	goalNodes, hasMoreGoals, _ := t.Store.ListByKindPage(db.KindGoal, beforeGoalID, goalsLimit)
	intentNodes, hasMoreIntents, _ := t.Store.ListByKindPage(db.KindIntent, beforeIntentID, intentsLimit)
	factNodes, hasMoreFacts, _ := t.Store.ListByKindPage(db.KindFact, beforeFactID, factsLimit)
	arts, _ := pg.ListTaskArtifacts(taskID)

	// Collect provenance activity IDs across both paged and pinned facts so legacy
	// facts without execution_origin still report accurate backend_executed vs external_reported.
	actIDs := make([]int64, 0)
	seenAct := map[int64]bool{}
	collectActIDs := func(ns []*db.Node) {
		for _, n := range ns {
			if n == nil {
				continue
			}
			var fp map[string]any
			if json.Unmarshal(n.Payload, &fp) == nil {
				if aidf, ok := fp["provenance_activity_id"].(float64); ok && int64(aidf) > 0 {
					aid := int64(aidf)
					if !seenAct[aid] {
						seenAct[aid] = true
						actIDs = append(actIDs, aid)
					}
				}
			}
		}
	}
	collectActIDs(factNodes)
	collectActIDs(pinnedTypedFacts)
	actByID := map[int64]db.Activity{}
	if len(actIDs) > 0 {
		if acts, err := t.Store.ActivityByIDs(actIDs); err == nil {
			for _, a := range acts {
				actByID[a.ID] = a
			}
		}
	}

	findingIDByNodeID := map[int64]int64{}
	var findingNodes []*db.Node
	var hasMoreFindings bool
	if !coverageOnly {
		findingNodes, hasMoreFindings, _ = t.Store.ListByKindPage(db.KindFinding, beforeFindingID, findingsLimit)
		if rows, qErr := pg.Query(`SELECT id, COALESCE(node_id, 0) FROM findings WHERE task_id = $1 AND node_id IS NOT NULL`, taskID); qErr == nil {
			for rows.Next() {
				var fid, nid int64
				if rows.Scan(&fid, &nid) == nil && fid > 0 && nid > 0 {
					findingIDByNodeID[nid] = fid
				}
			}
			_ = rows.Close()
		}

	}

	factFrom := map[int64]int64{}
	factIDs := make([]int64, 0, len(factNodes)+len(pinnedTypedFacts))
	seenFact := map[int64]bool{}
	for _, nodes := range [][]*db.Node{factNodes, pinnedTypedFacts} {
		for _, node := range nodes {
			if node != nil && !seenFact[node.ID] {
				seenFact[node.ID] = true
				factIDs = append(factIDs, node.ID)
			}
		}
	}
	if sources, err := t.Store.YieldSourcesForFacts(factIDs); err == nil {
		factFrom = sources
	}

	buckets := buildHandoffNodeBuckets(handoffBucketInput{
		OriginID:            originID,
		OriginNode:          originNode,
		PinnedOpenGoals:     pinnedOpenGoals,
		GoalPage:            goalNodes,
		PinnedActiveIntents: pinnedActiveIntents,
		IntentPage:          intentNodes,
		PinnedTypedFacts:    pinnedTypedFacts,
		FactPage:            factNodes,
		FindingPage:         findingNodes,
		HasMoreGoals:        hasMoreGoals,
		HasMoreIntents:      hasMoreIntents,
		HasMoreFacts:        hasMoreFacts,
		HasMoreFindings:     hasMoreFindings,
		GoalsLimit:          goalsLimit,
		IntentsLimit:        intentsLimit,
		FactsLimit:          factsLimit,
		FindingsLimit:       findingsLimit,
		ActByID:             actByID,
		FindingIDByNodeID:   findingIDByNodeID,
		FactFrom:            factFrom,
	})
	if coverageOnly {
		writeJSON(w, http.StatusOK, coverageHandoff(taskID, originID, s.resolvedTaskStatus(t), arts, buckets))
		return
	}
	lifecycle := t.lifecycleSnapshot()
	anns, _ := pg.ListREAnnotations(taskID, 0)
	goals := buckets.Goals
	openIntents := buckets.OpenIntents
	doneIntents := buckets.DoneIntents
	inactiveIntents := buckets.InactiveIntents
	facts := buckets.Facts
	mathModels := buckets.MathModels
	milestones := buckets.Milestones
	deadEnds := buckets.DeadEnds
	findings := buckets.Findings

	hArts := make([]handoffArtifact, 0, len(arts))
	symSummaries := make([]handoffSymbolSummary, 0, len(arts))
	for _, a := range arts {
		hArts = append(hArts, handoffArtifact{
			ID:       a.ID,
			Filename: a.Filename,
			Role:     a.Role,
			Size:     a.Size,
			Format:   a.Format,
			Arch:     a.Arch,
			Bits:     a.Bits,
			SHA256:   a.SHA256,
		})
		if syms, sErr := pg.ListRESymbols(taskID, a.ID, "", "", 1000); sErr == nil && len(syms) > 0 {
			const sampleCap = 25
			sample := make([]handoffSymbolBrief, 0, min(len(syms), sampleCap))
			for i, sym := range syms {
				if i >= sampleCap {
					break
				}
				vaStr := ""
				if sym.VA != nil {
					vaStr = fmt.Sprintf("0x%x", *sym.VA)
				}
				nm := sym.Name
				if sym.RenamedTo != "" {
					nm = sym.RenamedTo + " (" + sym.Name + ")"
				}
				sample = append(sample, handoffSymbolBrief{
					VA:          vaStr,
					Name:        nm,
					Kind:        sym.Kind,
					OriginClass: sym.OriginClass,
					Annotated:   sym.Annotated,
				})
			}
			symSummaries = append(symSummaries, handoffSymbolSummary{
				ArtifactID: a.ID,
				Filename:   a.Filename,
				Total:      len(syms),
				Sample:     sample,
			})
		}
	}

	hAnns := make([]handoffAnnotation, 0, len(anns))
	for _, an := range anns {
		vaStr := ""
		if an.VA != nil {
			vaStr = fmt.Sprintf("0x%x", *an.VA)
		}
		hAnns = append(hAnns, handoffAnnotation{
			ID:          an.ID,
			ArtifactID:  an.ArtifactID,
			VA:          vaStr,
			Status:      an.Status,
			RenamedTo:   an.RenamedTo,
			Label:       an.Label,
			Comment:     truncateText(an.Comment, 260),
			EvidenceRef: an.EvidenceRef,
		})
	}

	var hFlow *handoffFlowSummary
	if fg, _, fErr := pg.GetREFlowGraph(taskID); fErr == nil && fg != nil {
		prov, _ := pg.ResolveREFlowProvenance(taskID, fg)
		st := make([]handoffFlowStage, 0, len(fg.Stages))
		for _, sg := range fg.Stages {
			st = append(st, handoffFlowStage{
				ID:         sg.ID,
				Kind:       sg.Kind,
				Status:     sg.Status,
				Title:      sg.Title,
				ArtifactID: sg.ArtifactID,
				VA:         sg.VA,
				SymbolName: sg.SymbolName,
			})
		}
		ed := make([]handoffFlowEdge, 0, len(fg.Edges))
		for _, eg := range fg.Edges {
			ed = append(ed, handoffFlowEdge{
				From:   eg.From,
				To:     eg.To,
				Kind:   eg.Kind,
				Status: eg.Status,
				Label:  eg.Label,
			})
		}
		hFlow = &handoffFlowSummary{
			Title:                 fg.Title,
			SummaryBar:            fg.SummaryBar,
			UpdatedAt:             fg.UpdatedAt,
			TotalConfirmedStages:  prov.TotalConfirmedStages,
			BackedConfirmedStages: prov.BackedConfirmedStages,
			TotalConfirmedEdges:   prov.TotalConfirmedEdges,
			BackedConfirmedEdges:  prov.BackedConfirmedEdges,
			IsLegacy:              prov.IsLegacy,
			Stages:                st,
			Edges:                 ed,
		}
	}

	var (
		hIntelSources []handoffIntelSource
		hIntelClaims  []handoffIntelClaim
		hTILookups    []handoffTILookup
	)
	if srcs, sErr := pg.ListREIntelSources(taskID); sErr == nil && len(srcs) > 0 {
		srcMap := make(map[int64]re.IntelSource, len(srcs))
		hIntelSources = make([]handoffIntelSource, 0, len(srcs))
		for _, src := range srcs {
			srcMap[src.ID] = src
			hIntelSources = append(hIntelSources, handoffIntelSource{
				ID:            src.ID,
				EvidenceRef:   fmt.Sprintf("src:%d", src.ID),
				Title:         truncateText(src.Title, 180),
				Publisher:     src.Publisher,
				URL:           src.URL,
				SourceType:    src.SourceType,
				OriginType:    src.OriginType,
				AccessStatus:  src.AccessStatus,
				PublishedAt:   src.PublishedAt,
				CitedSourceID: src.CitedSourceID,
			})
		}
		if cls, cErr := pg.ListREIntelClaims(taskID); cErr == nil && len(cls) > 0 {
			hIntelClaims = make([]handoffIntelClaim, 0, len(cls))
			for _, cl := range cls {
				prov := re.AnalyzeSupportingObservations(cl, srcMap)
				hIntelClaims = append(hIntelClaims, handoffIntelClaim{
					ID:                          cl.ID,
					EvidenceRef:                 fmt.Sprintf("claim:%d", cl.ID),
					Statement:                   truncateText(cl.Statement, 260),
					Confidence:                  cl.Confidence,
					Category:                    cl.Category,
					IndependentObservationCount: prov.IndependentCount,
				})
			}
		}
	} else if cls, cErr := pg.ListREIntelClaims(taskID); cErr == nil && len(cls) > 0 {
		hIntelClaims = make([]handoffIntelClaim, 0, len(cls))
		for _, cl := range cls {
			prov := re.AnalyzeSupportingObservations(cl, map[int64]re.IntelSource{})
			hIntelClaims = append(hIntelClaims, handoffIntelClaim{
				ID:                          cl.ID,
				EvidenceRef:                 fmt.Sprintf("claim:%d", cl.ID),
				Statement:                   truncateText(cl.Statement, 260),
				Confidence:                  cl.Confidence,
				Category:                    cl.Category,
				IndependentObservationCount: prov.IndependentCount,
			})
		}
	}
	if lookups, lErr := pg.ListRETILookupsPage(taskID, 20); lErr == nil && len(lookups) > 0 {
		hTILookups = make([]handoffTILookup, 0, len(lookups))
		for _, lk := range lookups {
			hTILookups = append(hTILookups, handoffTILookup{
				ID:            lk.ID,
				Defanged:      lk.Defanged,
				IndicatorType: lk.IndicatorType,
				AnyHit:        lk.AnyHit,
				Families:      lk.Families,
				QueriedAt:     lk.QueriedAt,
			})
		}
	}

	skills := s.listHandoffSkills(t.Domain)
	solverEnv := re.CachedPythonSolverEnv()
	solverJobs := s.reSolverJobs().List(taskID, 10)
	var deobfKitsPtr *re.DeobfKitsInfo
	if kits := re.DetectLocalDeobfKits(); kits.Available {
		deobfKitsPtr = &kits
	}

	resumeRules := []string{
		"Do NOT re-read raw files already captured by backend_executed facts unless testing a concrete contradiction or boundary vector.",
		"Load matching RE skills via GET /api/skills/<name>/files/SKILL.md (especially re-methodology and re-solvers-and-crypto before big-int/crypto solving).",
		"For a math_model, record the input domain, observation order, equation and source of each expected value. Count tested inputs and independent sources separately. State which assumptions remain unverified.",
		"A verified refutation is a milestone for its own intent. Reserve dead_end for a bounded negative result and preserve tested bounds in scope and summary. If no available observation distinguishes the remaining predictions, leave the question open and record the missing evidence once.",
		"execution_origin identifies where a computation ran. Check the data and assumptions separately before relying on the result.",
		"When statically unpacking or decrypting an executable, do not stop at a broken-IAT dump: reconstruct a complete, handoff-ready unpacked binary per re-packers-and-obfuscation §2C.1 (restore OEP, rebuild Import Directory/IAT, and patch verified packer-redirected indirect API wrappers back to real IAT slots with zero fabrication and an auditable patch record; mark genuinely unrecoverable imports explicitly as partial_unpack), register it as a child artifact (ARTEX_EXTRACT_DIR or POST /api/re/artifacts/upload?task_id={id}&role=extracted&parent_artifact_id={aid}&provenance=static_unpack), and index it with a static analyzer before shooting PoCs.",
		"When importing symbols via POST /api/tasks/{id}/re/artifacts/{aid}/import, include caller->callee xrefs[], function size, and disasm/pseudocode when available (or run an integrated analyzer on the unpacked child artifact), and resolve any returned warnings.",
		"Publish Execution Flow via reartex_cli.py set-flow --strict (or PUT /api/tasks/{id}/re/flow?strict=1) using canonical FlowStage fields (id, step, phase, title, kind=entry|stage|decision|hook|transform|data|real|decoy|sink, action, technique, details[], va, symbol_name, evidence_refs) and FlowEdge kinds (flow|branch_real|decoy|hook|data_mutate|unpack|ipc) plus summary_bar; check any response warnings.",
		"Before closing any RE task (CTF, crackme, native binary, or malware), separate objective completion from artifact quality and human reviewability: keep raw provider output distinct from analyst renames/interpretations, never count comments on unresolved JUMPOUT stubs or single-trace emulation slices as full-CFG code recovery (report exact full-CFG recovered vs trace-only probed vs unresolved stub coverage, and mark Artifact quality as Partial when protected routines remain unresolved), record explicit partial_unpack or unverified scope limits (imports, relocations, unresolved VM handlers) rather than presenting a partial artifact as complete, and record a concise 5-line closing handoff summary (Objective, Artifact quality, Human readability, Known limitations, Evidence) so another analyst can verify the workspace without chat history.",
	}
	reProf := t.REProfile.Normalized()
	if reProf.Objective == re.ObjectiveMalwareDefense || reProf.ReportTemplate == re.TemplateMalwareReport {
		resumeRules = append(resumeRules,
			"CLIENT REPORT LANGUAGE (MANDATORY): Author the client-facing Malware Report directly in native Vietnamese (language='vi') following skills/malware-report/SKILL.md and references/writing.md — EVEN WHEN this task description, handoff prompt, API schema, or tool instructions are in English. Never write an English report and translate it; author fresh Vietnamese analyst prose keeping standard English security terms (Persistence, Defense Evasion, DLL Sideloading, Shellcode, C2, IOC, SHA-256). Only use language='en' when the user explicitly requests an English report.",
			"REPORT FLOW ARTWORK (AGENT-GENERATED): For the client-facing Report Flow diagram (assets/report_flow.png), do NOT rely on REartex's auto-rendered JSON box template. Follow skills/malware-report-flow/SKILL.md (matching references/lxbase_flow_reference.png and assets/style-tokens.json: white canvas, thin mint rounded cards, custom vector pictograms, inline sub-pipelines, minimal English labels), generate bespoke 1920x1080 SVG or PNG artwork yourself, visually inspect the rendered PNG, and upload it via POST /api/tasks/{id}/re/report-flow/image. Reserve structured JSON PUT /api/tasks/{id}/re/flow strictly for Binary Topology Execution Flow.",
		)
	}

	payload := handoffPayload{
		GeneratedAt:  time.Now().UTC(),
		TaskID:       taskID,
		Name:         t.Name,
		Domain:       t.Domain,
		Status:       s.resolvedTaskStatus(t),
		StoredStatus: lifecycle.Status,
		Paused:       lifecycle.Paused,
		Goal:         t.Goal,
		DocsURL:      "/api/brain/docs",
		OpenAPIURL:   "/api/openapi.json",
		OriginFactID: originID,
		ResumeRules:  resumeRules,
		Goals:           goals,
		OpenIntents:     openIntents,
		DoneIntents:     doneIntents,
		InactiveIntents: inactiveIntents,
		MathModels:      mathModels,
		Milestones:      milestones,
		DeadEnds:        deadEnds,
		Facts:           facts,
		Findings:        findings,
		Artifacts:       hArts,
		SymbolSummaries: symSummaries,
		Annotations:     hAnns,
		FlowGraph:       hFlow,
		IntelSources:    hIntelSources,
		IntelClaims:     hIntelClaims,
		TILookups:       hTILookups,
		Skills:          skills,
		SolverJobs:      solverJobs,
		SolverEnv:       solverEnv,
		SolverEnvLine:   solverEnv.Summary(),
		DeobfKits:       deobfKitsPtr,
		Pagination:      buckets.Pagination,
		Counts: map[string]int{
			"goals":            len(goals),
			"open_goals":       buckets.OpenGoalsCount,
			"open_intents":     len(openIntents),
			"done_intents":     len(doneIntents),
			"inactive_intents": len(inactiveIntents),
			"facts":            len(facts),
			"math_models":      len(mathModels),
			"milestones":       len(milestones),
			"dead_ends":        len(deadEnds),
			"findings":         len(findings),
			"artifacts":        len(hArts),
			"annotations":      len(hAnns),
			"intel_sources":    len(hIntelSources),
			"intel_claims":     len(hIntelClaims),
			"ti_lookups":       len(hTILookups),
			"solver_jobs":      len(solverJobs),
		},
	}

	fmtParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if fmtParam == "markdown" || fmtParam == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(renderHandoffMarkdown(payload)))
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func renderHandoffMarkdown(h handoffPayload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# REartex Task #%d Handoff — %s\n\n", h.TaskID, h.Name)
	fmt.Fprintf(&b, "- **Domain**: `%s` | **Status**: `%s` (stored=`%s`, paused=`%v`)\n", h.Domain, h.Status, h.StoredStatus, h.Paused)
	fmt.Fprintf(&b, "- **Goal**: %s\n", h.Goal)
	fmt.Fprintf(&b, "- **API Manual**: `GET /api/brain/docs` (Markdown/JSON) · `GET /api/openapi.json` · skill `re-artex-api` · MCP `reartex-mcp`\n")
	fmt.Fprintf(&b, "- **Solver Env (probed)**: %s\n", h.SolverEnvLine)
	if trunc, _ := h.Pagination["truncated"].(bool); trunc {
		var pages []string
		if nq, ok := h.Pagination["next_queries"].(map[string]string); ok {
			for _, k := range []string{"goals", "intents", "facts", "findings"} {
				if q, exists := nq[k]; exists && q != "" {
					pages = append(pages, fmt.Sprintf("%s=`%s`", k, q))
				}
			}
		} else {
			if id, ok := h.Pagination["next_before_goal_id"]; ok && id != nil {
				pages = append(pages, fmt.Sprintf("goals=`?before_goal_id=%v&goals_limit=100`", id))
			}
			if id, ok := h.Pagination["next_before_intent_id"]; ok && id != nil {
				pages = append(pages, fmt.Sprintf("intents=`?before_intent_id=%v&intents_limit=200`", id))
			}
			if id, ok := h.Pagination["next_before_fact_id"]; ok && id != nil {
				pages = append(pages, fmt.Sprintf("facts=`?before_fact_id=%v&facts_limit=200`", id))
			}
			if id, ok := h.Pagination["next_before_finding_id"]; ok && id != nil {
				pages = append(pages, fmt.Sprintf("findings=`?before_finding_id=%v&findings_limit=200`", id))
			}
		}
		if len(pages) > 0 {
			fmt.Fprintf(&b, "- **History Window**: active goals/intents, origin fact, and latest math_models/milestones/dead_ends are pinned; older history truncated (%s)\n", strings.Join(pages, ", "))
		} else {
			fmt.Fprintf(&b, "- **History Window**: active goals/intents, origin fact, and latest math_models/milestones/dead_ends are pinned; older history truncated\n")
		}
	}
	b.WriteString("\n")

	b.WriteString("## Resume Rules\n")
	for _, r := range h.ResumeRules {
		fmt.Fprintf(&b, "- %s\n", r)
	}

	b.WriteString("\n## Goals\n")
	for _, g := range h.Goals {
		if g.State == "open" {
			fmt.Fprintf(&b, "- **OPEN** Goal #%d [`%s`]: %s\n", g.ID, g.State, g.Text)
		} else {
			fmt.Fprintf(&b, "- Goal #%d [`%s`]: %s\n", g.ID, g.State, g.Text)
		}
	}

	b.WriteString("\n## Intents\n")
	for _, it := range h.OpenIntents {
		fmt.Fprintf(&b, "- **ACTIVE** #%d [`%s`]: %s\n", it.ID, it.State, it.Summary)
		if it.Rationale != "" {
			fmt.Fprintf(&b, "  - Rationale: %s\n", it.Rationale)
		}
	}
	for _, it := range h.DoneIntents {
		fmt.Fprintf(&b, "- DONE #%d [`%s`]: %s\n", it.ID, it.State, it.Summary)
	}
	if len(h.InactiveIntents) > 0 {
		b.WriteString("\n### Blocked / Stopped / Other Inactive Intents\n")
		for _, it := range h.InactiveIntents {
			fmt.Fprintf(&b, "- **INACTIVE** #%d [`%s`]: %s\n", it.ID, it.State, it.Summary)
			if it.Rationale != "" {
				fmt.Fprintf(&b, "  - Rationale: %s\n", it.Rationale)
			}
		}
	}

	if len(h.MathModels) > 0 {
		b.WriteString("\n## Math Models (Structured)\n")
		for _, m := range h.MathModels {
			fmt.Fprintf(&b, "- Fact #%d (%s): %s\n", m.ID, formatHandoffFactMeta(m), m.Summary)
			if m.ModelRef != "" {
				fmt.Fprintf(&b, "  - model_ref: `%s`\n", m.ModelRef)
			}
			if m.Evidence != "" {
				fmt.Fprintf(&b, "  - evidence: %s\n", truncateText(m.Evidence, 300))
			}
			if m.ProvenanceNote != "" {
				fmt.Fprintf(&b, "  - provenance_note: %s\n", truncateText(m.ProvenanceNote, 240))
			}
			if m.Scope != nil {
				if raw, err := json.Marshal(m.Scope); err == nil {
					fmt.Fprintf(&b, "  - scope: `%s`\n", truncateText(string(raw), 400))
				}
			}
			if m.Structured != nil {
				if raw, err := json.Marshal(m.Structured); err == nil {
					fmt.Fprintf(&b, "  - structured: `%s` (full JSON via `GET /api/tasks/%d/brain/handoff` or `node_detail(%d)`)\n", truncateText(string(raw), 800), h.TaskID, m.ID)
				}
			}
		}
	}

	if len(h.Milestones) > 0 {
		b.WriteString("\n## Milestones & Refutations\n")
		for _, ms := range h.Milestones {
			fmt.Fprintf(&b, "- Fact #%d (%s): %s\n", ms.ID, formatHandoffFactMeta(ms), ms.Summary)
			if ms.Evidence != "" {
				fmt.Fprintf(&b, "  - evidence: %s\n", truncateText(ms.Evidence, 300))
			}
			if ms.ProvenanceNote != "" {
				fmt.Fprintf(&b, "  - provenance_note: %s\n", truncateText(ms.ProvenanceNote, 240))
			}
			if ms.Scope != nil {
				if raw, err := json.Marshal(ms.Scope); err == nil {
					fmt.Fprintf(&b, "  - scope: `%s`\n", truncateText(string(raw), 400))
				}
			}
			if ms.Structured != nil {
				if raw, err := json.Marshal(ms.Structured); err == nil {
					fmt.Fprintf(&b, "  - structured: `%s`\n", truncateText(string(raw), 400))
				}
			}
		}
	}

	if len(h.DeadEnds) > 0 {
		b.WriteString("\n## Scoped Dead-Ends (Do Not Repeat Within Tested Bounds)\n")
		for _, d := range h.DeadEnds {
			fmt.Fprintf(&b, "- Fact #%d (%s): %s\n", d.ID, formatHandoffFactMeta(d), d.Summary)
			if d.Evidence != "" {
				fmt.Fprintf(&b, "  - evidence: %s\n", truncateText(d.Evidence, 300))
			}
			if d.ProvenanceNote != "" {
				fmt.Fprintf(&b, "  - provenance_note: %s\n", truncateText(d.ProvenanceNote, 240))
			}
			if d.Scope != nil {
				if raw, err := json.Marshal(d.Scope); err == nil {
					fmt.Fprintf(&b, "  - scope: `%s`\n", truncateText(string(raw), 400))
				}
			}
		}
	}

	b.WriteString("\n## Facts\n")
	for _, f := range h.Facts {
		origin := f.ExecutionOrigin
		if origin == "" {
			origin = "unspecified"
		}
		fmt.Fprintf(&b, "- #%d (`%s`, `%s`, origin=`%s`): %s\n", f.ID, f.FactType, f.Tier, origin, f.Summary)
		if f.Detail != "" {
			fmt.Fprintf(&b, "  - %s\n", truncateText(f.Detail, 360))
		}
	}

	b.WriteString("\n## Findings\n")
	if len(h.Findings) == 0 {
		b.WriteString("- *(none yet)*\n")
	} else {
		for _, f := range h.Findings {
			if f.EvidenceRef != "" {
				fmt.Fprintf(&b, "- node #%d (`%s`) [`%s`]: %s\n", f.ID, f.EvidenceRef, f.Severity, f.Name)
			} else {
				fmt.Fprintf(&b, "- #%d [`%s`]: %s\n", f.ID, f.Severity, f.Name)
			}
		}
	}

	b.WriteString("\n## Artifacts & Symbols\n")
	for _, a := range h.Artifacts {
		fmt.Fprintf(&b, "- Artifact #%d: `%s` (%d B, role=`%s`, format=`%s`, arch=`%s`, sha256=`%s`)\n",
			a.ID, a.Filename, a.Size, a.Role, a.Format, a.Arch, truncateText(a.SHA256, 16))
	}
	for _, ss := range h.SymbolSummaries {
		fmt.Fprintf(&b, "- Symbols for artifact #%d (`%s`): %d total (showing %d)\n", ss.ArtifactID, ss.Filename, ss.Total, len(ss.Sample))
	}

	if h.FlowGraph != nil {
		fmt.Fprintf(&b, "\n## Execution Flow (SVG omitted) — %s\n", h.FlowGraph.Title)
		fmt.Fprintf(&b, "- Provenance: stages `%d/%d`, edges `%d/%d` backed (legacy=`%v`)\n",
			h.FlowGraph.BackedConfirmedStages, h.FlowGraph.TotalConfirmedStages,
			h.FlowGraph.BackedConfirmedEdges, h.FlowGraph.TotalConfirmedEdges, h.FlowGraph.IsLegacy)
		for _, sg := range h.FlowGraph.Stages {
			vaPart := ""
			if sg.VA != "" {
				vaPart = " @ " + sg.VA
			}
			fmt.Fprintf(&b, "- `[%s]` (%s/%s): %s%s\n", sg.ID, sg.Kind, sg.Status, sg.Title, vaPart)
		}
	}

	if len(h.IntelSources) > 0 || len(h.IntelClaims) > 0 || len(h.TILookups) > 0 {
		fmt.Fprintf(&b, "\n## Threat Intelligence (%d sources, %d claims, %d lookups)\n", len(h.IntelSources), len(h.IntelClaims), len(h.TILookups))
		for _, src := range h.IntelSources {
			fmt.Fprintf(&b, "- `%s` [%s/%s/%s]: %s (%s)\n", src.EvidenceRef, src.SourceType, src.OriginType, src.AccessStatus, src.Title, src.Publisher)
		}
		for _, cl := range h.IntelClaims {
			fmt.Fprintf(&b, "- `%s` [%s/%s, indep=%d]: %s\n", cl.EvidenceRef, cl.Category, cl.Confidence, cl.IndependentObservationCount, cl.Statement)
		}
		for _, lk := range h.TILookups {
			fmt.Fprintf(&b, "- lookup #%d (`%s` %s, hit=%v, families=%v)\n", lk.ID, lk.IndicatorType, lk.Defanged, lk.AnyHit, lk.Families)
		}
	}

	if len(h.SolverJobs) > 0 {
		b.WriteString("\n## Async Solver Jobs & Checkpoints\n")
		for _, jb := range h.SolverJobs {
			lbl := ""
			if jb.Label != "" {
				lbl = " (" + jb.Label + ")"
			}
			fmt.Fprintf(&b, "- `%s`%s [`%s`, %.1fs/%ds, cp=`%s`, files=%d]\n",
				jb.ID, lbl, jb.Status, jb.ElapsedSeconds, jb.TimeoutSeconds, jb.CheckpointKey, len(jb.CheckpointFiles))
			if jb.CheckpointPreview != nil {
				if raw, err := json.Marshal(jb.CheckpointPreview); err == nil {
					fmt.Fprintf(&b, "  - checkpoint.json: `%s`\n", truncateText(string(raw), 320))
				}
			}
			if jb.Error != "" {
				fmt.Fprintf(&b, "  - note: %s\n", truncateText(jb.Error, 220))
			}
		}
	}

	if len(h.Skills) > 0 {
		b.WriteString("\n## Available RE Skills (fetch via GET API)\n")
		for _, sk := range h.Skills {
			fmt.Fprintf(&b, "- `%s` (`%s`): %s\n", sk.Name, sk.APIPath, truncateText(sk.Description, 140))
		}
	}
	return b.String()
}

func formatHandoffFactMeta(f handoffFact) string {
	parts := make([]string, 0, 7)
	tier := f.Tier
	if tier == "" {
		tier = "unverified"
	}
	parts = append(parts, "tier="+tier)
	if f.Confidence != "" {
		parts = append(parts, "confidence="+f.Confidence)
	}
	if f.Source != "" {
		parts = append(parts, "source="+f.Source)
	}
	if f.Provenance != "" {
		parts = append(parts, "provenance="+f.Provenance)
	}
	origin := f.ExecutionOrigin
	if origin == "" {
		origin = "unspecified"
	}
	parts = append(parts, "origin="+origin)
	if f.FromIntent > 0 {
		parts = append(parts, fmt.Sprintf("intent=#%d", f.FromIntent))
	}
	if f.ProvenanceActivityID > 0 {
		parts = append(parts, fmt.Sprintf("activity=#%d", f.ProvenanceActivityID))
	}
	return strings.Join(parts, ", ")
}
