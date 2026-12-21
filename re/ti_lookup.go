package re

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// TILookupRequest configures a strictly read-only Threat Intelligence / Public Sandbox
// indicator lookup. Raw samples are NEVER uploaded to external services.
type TILookupRequest struct {
	RequestID     string   `json:"request_id,omitempty"`
	Indicator     string   `json:"indicator"`                // hash (SHA256/SHA1/MD5), IP, IP:port, domain, URL, or tag
	IndicatorType string   `json:"indicator_type,omitempty"` // auto | sha256 | sha1 | md5 | ip | ip_port | domain | url | tag
	Sources       []string `json:"sources,omitempty"`        // optional subset: internetdb, threatfox, malwarebazaar, urlhaus, otx, virustotal, triage
	Objective     string   `json:"-"`                        // task RE objective (CTF is always refused)
	NetworkPolicy string   `json:"-"`                        // must be "restricted" (offline is always refused)
}

// TISourceResult captures one external Threat Intel source's read-only lookup output.
type TISourceResult struct {
	Source   string         `json:"source"`
	Status   string         `json:"status"` // hit | not_found | skipped | auth_required | error
	Summary  string         `json:"summary,omitempty"`
	Families []string       `json:"families,omitempty"`
	Tags     []string       `json:"tags,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	Error    string         `json:"error,omitempty"`
}

// TILookupResult aggregates read-only TI/sandbox corroboration across sources.
type TILookupResult struct {
	ID            int64             `json:"id,omitempty"`
	Persisted     bool              `json:"persisted"`
	PersistError  string            `json:"persist_error,omitempty"`
	Indicator     string            `json:"indicator"`
	IndicatorType string            `json:"indicator_type"`
	Defanged      string            `json:"defanged"`
	QueriedAt     string            `json:"queried_at"`
	PolicyNote    string            `json:"policy_note"`
	Families      []string          `json:"families,omitempty"`
	Tags          []string          `json:"tags,omitempty"`
	RelatedHashes []string          `json:"related_hashes,omitempty"`
	Sources       []TISourceResult  `json:"sources"`
	PivotURLs     map[string]string `json:"pivot_urls"`
	AnyHit        bool              `json:"any_hit"`
}

// TILookupRecord is the persisted task-scoped snapshot of a read-only TI/sandbox lookup.
type TILookupRecord struct {
	ID            int64             `json:"id"`
	TaskID        int64             `json:"task_id"`
	Indicator     string            `json:"indicator"`
	IndicatorType string            `json:"indicator_type"`
	Defanged      string            `json:"defanged"`
	AnyHit        bool              `json:"any_hit"`
	Families      []string          `json:"families,omitempty"`
	Tags          []string          `json:"tags,omitempty"`
	RelatedHashes []string          `json:"related_hashes,omitempty"`
	Sources       []TISourceResult  `json:"sources"`
	PivotURLs     map[string]string `json:"pivot_urls,omitempty"`
	PolicyNote    string            `json:"policy_note,omitempty"`
	QueriedAt     string            `json:"queried_at"`
	CreatedAt     time.Time         `json:"created_at"`
}

var (
	reHex64 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	reHex40 = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	reHex32 = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
)

// RefangIndicator converts common defanged forms (hxxp, [.], [:]) back to raw lookup strings.
func RefangIndicator(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "[.]", ".")
	s = strings.ReplaceAll(s, "(.)", ".")
	s = strings.ReplaceAll(s, "[:]", ":")
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "hxxps://") {
		s = "https://" + s[8:]
	} else if strings.HasPrefix(low, "hxxp://") {
		s = "http://" + s[7:]
	}
	return strings.TrimSpace(s)
}

// ClassifyTIIndicator infers the indicator kind and extracts host/IP when applicable.
func ClassifyTIIndicator(raw, explicitKind string) (kind, normalized, hostOnly string) {
	norm := RefangIndicator(raw)
	k := strings.ToLower(strings.TrimSpace(explicitKind))
	if k != "" && k != "auto" {
		hostOnly = extractHostFromIndicator(k, norm)
		return k, norm, hostOnly
	}
	switch {
	case reHex64.MatchString(norm):
		return "sha256", strings.ToLower(norm), ""
	case reHex40.MatchString(norm):
		return "sha1", strings.ToLower(norm), ""
	case reHex32.MatchString(norm):
		return "md5", strings.ToLower(norm), ""
	case strings.HasPrefix(strings.ToLower(norm), "http://") || strings.HasPrefix(strings.ToLower(norm), "https://"):
		return "url", norm, extractHostFromIndicator("url", norm)
	}
	if net.ParseIP(norm) != nil {
		return "ip", norm, norm
	}
	if h, _, err := net.SplitHostPort(norm); err == nil {
		if net.ParseIP(h) != nil {
			return "ip_port", norm, h
		}
		if strings.Contains(h, ".") {
			return "domain", h, h
		}
	}
	if strings.Contains(norm, ".") && !strings.ContainsAny(norm, " /\\@!") && len(norm) <= 253 {
		return "domain", strings.ToLower(norm), strings.ToLower(norm)
	}
	return "tag", norm, ""
}

func extractHostFromIndicator(kind, norm string) string {
	switch kind {
	case "ip":
		return norm
	case "ip_port":
		if h, _, err := net.SplitHostPort(norm); err == nil {
			return h
		}
		return norm
	case "url":
		if u, err := url.Parse(norm); err == nil {
			return u.Hostname()
		}
	case "domain":
		return norm
	}
	return ""
}

func defangForOutput(kind, norm string) string {
	switch kind {
	case "ip", "ip_port", "domain", "url":
		out := strings.ReplaceAll(norm, "http://", "hxxp://")
		out = strings.ReplaceAll(out, "https://", "hxxps://")
		out = strings.ReplaceAll(out, ".", "[.]")
		return out
	default:
		return norm
	}
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

var lookupRequestID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,96}$`)

// Validate applies the same request and policy checks before returning a saved response.
func (req TILookupRequest) Validate() error {
	if strings.EqualFold(strings.TrimSpace(req.Objective), ObjectiveCTF) {
		return errors.New("re_ti_lookup is disabled for CTF objectives (objective=ctf) to keep challenge solving self-contained")
	}
	if normalizeSolverNetworkPolicy(req.NetworkPolicy) != "restricted" {
		return errors.New("re_ti_lookup blocked under network_policy=offline; switch the task RE network_policy to 'restricted' to authorize read-only Threat Intel & public sandbox lookups")
	}
	ind := strings.TrimSpace(req.Indicator)
	if ind == "" {
		return errors.New("indicator is required")
	}
	if len(ind) > 512 {
		return errors.New("indicator exceeds 512-char safety bound (never pass raw file payloads)")
	}

	if req.RequestID != "" && !lookupRequestID.MatchString(req.RequestID) {
		return errors.New("invalid request_id")
	}
	return nil
}

// LookupThreatIntel runs strictly read-only Threat Intel & Public Sandbox queries
// against public APIs (zero file upload). Refused on CTF tasks or network_policy=offline.
func LookupThreatIntel(ctx context.Context, req TILookupRequest) (*TILookupResult, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	ind := strings.TrimSpace(req.Indicator)
	kind, norm, host := ClassifyTIIndicator(ind, req.IndicatorType)
	wanted := map[string]bool{}
	if len(req.Sources) > 0 {
		for _, s := range req.Sources {
			wanted[strings.ToLower(strings.TrimSpace(s))] = true
		}
	}
	want := func(name string) bool {
		return len(wanted) == 0 || wanted[name]
	}

	client := &http.Client{Timeout: 12 * time.Second}
	type task struct {
		name string
		fn   func() TISourceResult
	}
	var tasks []task
	if want("internetdb") && net.ParseIP(host) != nil {
		tasks = append(tasks, task{"internetdb", func() TISourceResult { return queryShodanInternetDB(ctx, client, host) }})
	}
	if want("threatfox") {
		tasks = append(tasks, task{"threatfox", func() TISourceResult { return queryThreatFox(ctx, client, kind, norm, host) }})
	}
	if want("malwarebazaar") && (kind == "sha256" || kind == "sha1" || kind == "md5" || kind == "tag") {
		tasks = append(tasks, task{"malwarebazaar", func() TISourceResult { return queryMalwareBazaar(ctx, client, kind, norm) }})
	}
	if want("urlhaus") && (kind == "url" || kind == "domain" || kind == "ip" || kind == "ip_port" || kind == "sha256" || kind == "md5") {
		tasks = append(tasks, task{"urlhaus", func() TISourceResult { return queryURLhaus(ctx, client, kind, norm, host) }})
	}
	if want("otx") && (kind == "sha256" || kind == "sha1" || kind == "md5" || kind == "ip" || kind == "ip_port" || kind == "domain") {
		tasks = append(tasks, task{"otx", func() TISourceResult { return queryAlienVaultOTX(ctx, client, kind, norm, host) }})
	}
	if want("virustotal") && firstEnv("VT_API_KEY", "VIRUSTOTAL_API_KEY") != "" && (kind == "sha256" || kind == "sha1" || kind == "md5" || kind == "ip" || kind == "ip_port" || kind == "domain") {
		tasks = append(tasks, task{"virustotal", func() TISourceResult { return queryVirusTotal(ctx, client, kind, norm, host) }})
	}
	if want("triage") && firstEnv("TRIAGE_API_KEY") != "" {
		tasks = append(tasks, task{"triage", func() TISourceResult { return queryTriage(ctx, client, norm) }})
	}

	results := make([]TISourceResult, len(tasks))
	var wg sync.WaitGroup
	for i, tk := range tasks {
		wg.Add(1)
		go func(idx int, fn func() TISourceResult) {
			defer wg.Done()
			results[idx] = fn()
		}(i, tk.fn)
	}
	wg.Wait()

	famSet := map[string]bool{}
	tagSet := map[string]bool{}
	hashSet := map[string]bool{}
	anyHit := false
	for _, r := range results {
		if r.Status == "hit" {
			anyHit = true
		}
		for _, f := range r.Families {
			if f = strings.TrimSpace(f); f != "" {
				famSet[f] = true
			}
		}
		for _, tg := range r.Tags {
			if tg = strings.TrimSpace(tg); tg != "" {
				tagSet[tg] = true
			}
		}
		if rh, ok := r.Data["related_hashes"].([]string); ok {
			for _, h := range rh {
				if h = strings.TrimSpace(h); h != "" {
					hashSet[h] = true
				}
			}
		}
	}

	return &TILookupResult{
		Indicator:     norm,
		IndicatorType: kind,
		Defanged:      defangForOutput(kind, norm),
		QueriedAt:     time.Now().UTC().Format(time.RFC3339),
		PolicyNote:    "READ-ONLY external Threat Intel corroboration (zero sample upload). Always keep External TI findings clearly distinguished from Direct Sample Evidence in reports.",
		Families:      sortedKeys(famSet),
		Tags:          sortedKeys(tagSet),
		RelatedHashes: sortedKeys(hashSet),
		Sources:       results,
		PivotURLs:     buildTIPivotURLs(kind, norm, host),
		AnyHit:        anyHit,
	}, nil
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func buildTIPivotURLs(kind, norm, host string) map[string]string {
	q := url.QueryEscape(norm)
	hq := url.QueryEscape(host)
	pivots := map[string]string{
		"threatfox":     "https://threatfox.abuse.ch/browse.php?search=ioc%3A" + q,
		"threat_zone":   "https://app.threat.zone/submissions?search=" + q,
		"triage":        "https://tria.ge/s?q=" + q,
		"virustotal":    "https://www.virustotal.com/gui/search/" + q,
		"malwarebazaar": "https://bazaar.abuse.ch/browse.php?search=" + q,
	}
	if kind == "sha256" || kind == "sha1" || kind == "md5" {
		pivots["virustotal"] = "https://www.virustotal.com/gui/file/" + norm
		pivots["koodous"] = "https://koodous.com/apks/" + norm
		pivots["hybrid_analysis"] = "https://www.hybrid-analysis.com/search?query=" + norm
	} else if net.ParseIP(host) != nil {
		pivots["shodan"] = "https://www.shodan.io/host/" + hq
		pivots["virustotal"] = "https://www.virustotal.com/gui/ip-address/" + hq
		pivots["urlhaus"] = "https://urlhaus.abuse.ch/host/" + hq + "/"
	} else if kind == "domain" {
		pivots["virustotal"] = "https://www.virustotal.com/gui/domain/" + hq
		pivots["urlhaus"] = "https://urlhaus.abuse.ch/host/" + hq + "/"
	}
	return pivots
}

func doJSONRequest(ctx context.Context, client *http.Client, method, rawURL string, body io.Reader, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "REartex-TI-Lookup/1.0 (read-only)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return resp.StatusCode, raw, err
}

func queryShodanInternetDB(ctx context.Context, client *http.Client, ip string) TISourceResult {
	st, raw, err := doJSONRequest(ctx, client, http.MethodGet, "https://internetdb.shodan.io/"+url.PathEscape(ip), nil, nil)
	if err != nil {
		return TISourceResult{Source: "internetdb", Status: "error", Error: err.Error()}
	}
	if st == http.StatusNotFound {
		return TISourceResult{Source: "internetdb", Status: "not_found", Summary: "No Shodan InternetDB record for IP"}
	}
	if st != http.StatusOK {
		return TISourceResult{Source: "internetdb", Status: "error", Error: fmt.Sprintf("HTTP %d", st)}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TISourceResult{Source: "internetdb", Status: "error", Error: err.Error()}
	}
	var tags []string
	if rawTags, ok := parsed["tags"].([]any); ok {
		for _, t := range rawTags {
			if s, ok := t.(string); ok {
				tags = append(tags, s)
			}
		}
	}
	ports := parsed["ports"]
	return TISourceResult{
		Source:  "internetdb",
		Status:  "hit",
		Summary: fmt.Sprintf("Shodan InternetDB open ports=%v hostnames=%v", ports, parsed["hostnames"]),
		Tags:    tags,
		Data:    parsed,
	}
}

func queryThreatFox(ctx context.Context, client *http.Client, kind, norm, host string) TISourceResult {
	payload := map[string]any{"query": "search_ioc", "search_term": norm}
	if kind == "tag" {
		payload = map[string]any{"query": "taginfo", "tag": norm, "limit": 20}
	}
	buf, _ := json.Marshal(payload)
	hdrs := map[string]string{"Content-Type": "application/json"}
	if key := firstEnv("THREATFOX_API_KEY", "ABUSECH_AUTH_KEY"); key != "" {
		hdrs["Auth-Key"] = key
	}
	st, raw, err := doJSONRequest(ctx, client, http.MethodPost, "https://threatfox-api.abuse.ch/api/v1/", bytes.NewReader(buf), hdrs)
	if err != nil {
		return TISourceResult{Source: "threatfox", Status: "error", Error: err.Error()}
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		return TISourceResult{Source: "threatfox", Status: "auth_required", Summary: "ThreatFox API requires free Auth-Key (set ABUSECH_AUTH_KEY or THREATFOX_API_KEY)"}
	}
	var parsed struct {
		QueryStatus string `json:"query_status"`
		Data        any    `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TISourceResult{Source: "threatfox", Status: "error", Error: fmt.Sprintf("HTTP %d: %v", st, err)}
	}
	if parsed.QueryStatus == "no_result" {
		// Retry host-only if query was ip_port or url
		if host != "" && host != norm {
			buf2, _ := json.Marshal(map[string]any{"query": "search_ioc", "search_term": host})
			if st2, raw2, err2 := doJSONRequest(ctx, client, http.MethodPost, "https://threatfox-api.abuse.ch/api/v1/", bytes.NewReader(buf2), hdrs); err2 == nil && st2 == http.StatusOK {
				_ = json.Unmarshal(raw2, &parsed)
			}
		}
	}
	if parsed.QueryStatus != "ok" {
		status := "not_found"
		if strings.Contains(strings.ToLower(parsed.QueryStatus), "auth") || strings.Contains(strings.ToLower(parsed.QueryStatus), "unauthorized") {
			status = "auth_required"
		}
		return TISourceResult{Source: "threatfox", Status: status, Summary: parsed.QueryStatus}
	}
	arr, _ := parsed.Data.([]any)
	famSet := map[string]bool{}
	tagSet := map[string]bool{}
	var samples []map[string]any
	for _, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if mp, _ := m["malware_printable"].(string); mp != "" {
			famSet[mp] = true
		}
		if mw, _ := m["malware"].(string); mw != "" {
			famSet[mw] = true
		}
		if tgs, ok := m["tags"].([]any); ok {
			for _, tg := range tgs {
				if s, ok := tg.(string); ok {
					tagSet[s] = true
				}
			}
		}
		if len(samples) < 10 {
			samples = append(samples, map[string]any{
				"id":                m["id"],
				"ioc":               m["ioc"],
				"ioc_type":          m["ioc_type"],
				"threat_type":       m["threat_type"],
				"malware_printable": m["malware_printable"],
				"confidence_level":  m["confidence_level"],
				"first_seen":        m["first_seen"],
				"reference":         m["reference"],
				"tags":              m["tags"],
			})
		}
	}
	return TISourceResult{
		Source:   "threatfox",
		Status:   "hit",
		Summary:  fmt.Sprintf("ThreatFox matched %d record(s)", len(arr)),
		Families: sortedKeys(famSet),
		Tags:     sortedKeys(tagSet),
		Data:     map[string]any{"count": len(arr), "records": samples},
	}
}

func queryMalwareBazaar(ctx context.Context, client *http.Client, kind, norm string) TISourceResult {
	form := url.Values{}
	if kind == "tag" {
		form.Set("query", "get_taginfo")
		form.Set("tag", norm)
		form.Set("limit", "15")
	} else {
		form.Set("query", "get_info")
		form.Set("hash", norm)
	}
	hdrs := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if key := firstEnv("MALWAREBAZAAR_API_KEY", "ABUSECH_AUTH_KEY"); key != "" {
		hdrs["Auth-Key"] = key
	}
	st, raw, err := doJSONRequest(ctx, client, http.MethodPost, "https://mb-api.abuse.ch/api/v1/", strings.NewReader(form.Encode()), hdrs)
	if err != nil {
		return TISourceResult{Source: "malwarebazaar", Status: "error", Error: err.Error()}
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		return TISourceResult{Source: "malwarebazaar", Status: "auth_required", Summary: "MalwareBazaar API requires free Auth-Key (set ABUSECH_AUTH_KEY or MALWAREBAZAAR_API_KEY)"}
	}
	var parsed struct {
		QueryStatus string           `json:"query_status"`
		Data        []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TISourceResult{Source: "malwarebazaar", Status: "error", Error: err.Error()}
	}
	if parsed.QueryStatus != "ok" || len(parsed.Data) == 0 {
		status := "not_found"
		if strings.Contains(strings.ToLower(parsed.QueryStatus), "auth") {
			status = "auth_required"
		}
		return TISourceResult{Source: "malwarebazaar", Status: status, Summary: parsed.QueryStatus}
	}
	famSet := map[string]bool{}
	tagSet := map[string]bool{}
	var hashes []string
	var compact []map[string]any
	for _, m := range parsed.Data {
		if sig, _ := m["signature"].(string); sig != "" {
			famSet[sig] = true
		}
		if sha, _ := m["sha256_hash"].(string); sha != "" {
			hashes = append(hashes, sha)
		}
		if tgs, ok := m["tags"].([]any); ok {
			for _, tg := range tgs {
				if s, ok := tg.(string); ok {
					tagSet[s] = true
				}
			}
		}
		if len(compact) < 10 {
			compact = append(compact, map[string]any{
				"sha256":     m["sha256_hash"],
				"file_name":  m["file_name"],
				"file_type":  m["file_type"],
				"file_size":  m["file_size"],
				"signature":  m["signature"],
				"first_seen": m["first_seen"],
				"tags":       m["tags"],
			})
		}
	}
	return TISourceResult{
		Source:   "malwarebazaar",
		Status:   "hit",
		Summary:  fmt.Sprintf("MalwareBazaar matched %d sample(s)", len(parsed.Data)),
		Families: sortedKeys(famSet),
		Tags:     sortedKeys(tagSet),
		Data:     map[string]any{"count": len(parsed.Data), "samples": compact, "related_hashes": hashes},
	}
}

func queryURLhaus(ctx context.Context, client *http.Client, kind, norm, host string) TISourceResult {
	var ep string
	form := url.Values{}
	switch kind {
	case "url":
		ep = "https://urlhaus-api.abuse.ch/v1/url/"
		form.Set("url", norm)
	case "sha256":
		ep = "https://urlhaus-api.abuse.ch/v1/payload/"
		form.Set("sha256_hash", norm)
	case "md5":
		ep = "https://urlhaus-api.abuse.ch/v1/payload/"
		form.Set("md5_hash", norm)
	default:
		ep = "https://urlhaus-api.abuse.ch/v1/host/"
		form.Set("host", host)
	}
	hdrs := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if key := firstEnv("URLHAUS_API_KEY", "ABUSECH_AUTH_KEY"); key != "" {
		hdrs["Auth-Key"] = key
	}
	st, raw, err := doJSONRequest(ctx, client, http.MethodPost, ep, strings.NewReader(form.Encode()), hdrs)
	if err != nil {
		return TISourceResult{Source: "urlhaus", Status: "error", Error: err.Error()}
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		return TISourceResult{Source: "urlhaus", Status: "auth_required", Summary: "URLhaus API requires free Auth-Key (set ABUSECH_AUTH_KEY or URLHAUS_API_KEY)"}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TISourceResult{Source: "urlhaus", Status: "error", Error: err.Error()}
	}
	qs, _ := parsed["query_status"].(string)
	if qs != "ok" {
		return TISourceResult{Source: "urlhaus", Status: "not_found", Summary: qs}
	}
	return TISourceResult{
		Source:  "urlhaus",
		Status:  "hit",
		Summary: fmt.Sprintf("URLhaus match (url_count=%v, signature=%v)", parsed["url_count"], parsed["signature"]),
		Data:    parsed,
	}
}

func queryAlienVaultOTX(ctx context.Context, client *http.Client, kind, norm, host string) TISourceResult {
	var ep string
	switch kind {
	case "sha256", "sha1", "md5":
		ep = "https://otx.alienvault.com/api/v1/indicators/file/" + url.PathEscape(norm) + "/general"
	case "ip", "ip_port":
		ep = "https://otx.alienvault.com/api/v1/indicators/IPv4/" + url.PathEscape(host) + "/general"
	case "domain":
		ep = "https://otx.alienvault.com/api/v1/indicators/domain/" + url.PathEscape(host) + "/general"
	default:
		return TISourceResult{Source: "otx", Status: "skipped"}
	}
	hdrs := map[string]string{}
	if key := firstEnv("OTX_API_KEY"); key != "" {
		hdrs["X-OTX-API-KEY"] = key
	}
	st, raw, err := doJSONRequest(ctx, client, http.MethodGet, ep, nil, hdrs)
	if err != nil {
		return TISourceResult{Source: "otx", Status: "error", Error: err.Error()}
	}
	if st == http.StatusNotFound {
		return TISourceResult{Source: "otx", Status: "not_found"}
	}
	if st != http.StatusOK {
		return TISourceResult{Source: "otx", Status: "error", Error: fmt.Sprintf("HTTP %d", st)}
	}
	var parsed struct {
		PulseInfo struct {
			Count  int `json:"count"`
			Pulses []struct {
				Name            string   `json:"name"`
				Tags            []string `json:"tags"`
				MalwareFamilies []any    `json:"malware_families"`
			} `json:"pulses"`
		} `json:"pulse_info"`
		ASN     string `json:"asn"`
		Country string `json:"country_name"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TISourceResult{Source: "otx", Status: "error", Error: err.Error()}
	}
	if parsed.PulseInfo.Count == 0 && parsed.ASN == "" {
		return TISourceResult{Source: "otx", Status: "not_found", Summary: "0 OTX pulses"}
	}
	famSet := map[string]bool{}
	tagSet := map[string]bool{}
	var pulseNames []string
	for _, p := range parsed.PulseInfo.Pulses {
		if len(pulseNames) < 8 {
			pulseNames = append(pulseNames, p.Name)
		}
		for _, tg := range p.Tags {
			tagSet[tg] = true
		}
		for _, mf := range p.MalwareFamilies {
			if s, ok := mf.(string); ok {
				famSet[s] = true
			} else if m, ok := mf.(map[string]any); ok {
				if dn, _ := m["display_name"].(string); dn != "" {
					famSet[dn] = true
				}
			}
		}
	}
	status := "not_found"
	if parsed.PulseInfo.Count > 0 {
		status = "hit"
	}
	return TISourceResult{
		Source:   "otx",
		Status:   status,
		Summary:  fmt.Sprintf("OTX pulses=%d asn=%s country=%s", parsed.PulseInfo.Count, parsed.ASN, parsed.Country),
		Families: sortedKeys(famSet),
		Tags:     sortedKeys(tagSet),
		Data: map[string]any{
			"pulse_count": parsed.PulseInfo.Count,
			"pulses":      pulseNames,
			"asn":         parsed.ASN,
			"country":     parsed.Country,
		},
	}
}

func queryVirusTotal(ctx context.Context, client *http.Client, kind, norm, host string) TISourceResult {
	key := firstEnv("VT_API_KEY", "VIRUSTOTAL_API_KEY")
	var ep string
	switch kind {
	case "sha256", "sha1", "md5":
		ep = "https://www.virustotal.com/api/v3/files/" + url.PathEscape(norm)
	case "ip", "ip_port":
		ep = "https://www.virustotal.com/api/v3/ip_addresses/" + url.PathEscape(host)
	case "domain":
		ep = "https://www.virustotal.com/api/v3/domains/" + url.PathEscape(host)
	default:
		return TISourceResult{Source: "virustotal", Status: "skipped"}
	}
	st, raw, err := doJSONRequest(ctx, client, http.MethodGet, ep, nil, map[string]string{"x-apikey": key})
	if err != nil {
		return TISourceResult{Source: "virustotal", Status: "error", Error: err.Error()}
	}
	if st == http.StatusNotFound {
		return TISourceResult{Source: "virustotal", Status: "not_found"}
	}
	if st != http.StatusOK {
		return TISourceResult{Source: "virustotal", Status: "error", Error: fmt.Sprintf("HTTP %d", st)}
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TISourceResult{Source: "virustotal", Status: "error", Error: err.Error()}
	}
	data, _ := parsed["data"].(map[string]any)
	attrs, _ := data["attributes"].(map[string]any)
	stats, _ := attrs["last_analysis_stats"].(map[string]any)
	famSet := map[string]bool{}
	if ptc, ok := attrs["popular_threat_classification"].(map[string]any); ok {
		if lbl, _ := ptc["suggested_threat_label"].(string); lbl != "" {
			famSet[lbl] = true
		}
	}
	return TISourceResult{
		Source:   "virustotal",
		Status:   "hit",
		Summary:  fmt.Sprintf("VirusTotal stats=%v", stats),
		Families: sortedKeys(famSet),
		Data: map[string]any{
			"last_analysis_stats":           stats,
			"popular_threat_classification": attrs["popular_threat_classification"],
			"meaningful_name":               attrs["meaningful_name"],
			"asn":                           attrs["asn"],
			"as_owner":                      attrs["as_owner"],
		},
	}
}

func queryTriage(ctx context.Context, client *http.Client, norm string) TISourceResult {
	key := firstEnv("TRIAGE_API_KEY")
	ep := "https://tria.ge/api/v0/search?query=" + url.QueryEscape(norm)
	st, raw, err := doJSONRequest(ctx, client, http.MethodGet, ep, nil, map[string]string{"Authorization": "Bearer " + key})
	if err != nil {
		return TISourceResult{Source: "triage", Status: "error", Error: err.Error()}
	}
	if st != http.StatusOK {
		return TISourceResult{Source: "triage", Status: "error", Error: fmt.Sprintf("HTTP %d", st)}
	}
	var parsed struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TISourceResult{Source: "triage", Status: "error", Error: err.Error()}
	}
	if len(parsed.Data) == 0 {
		return TISourceResult{Source: "triage", Status: "not_found"}
	}
	return TISourceResult{
		Source:  "triage",
		Status:  "hit",
		Summary: fmt.Sprintf("Hatching Tria.ge matched %d sandbox report(s)", len(parsed.Data)),
		Data:    map[string]any{"count": len(parsed.Data), "reports": parsed.Data[:min(len(parsed.Data), 8)]},
	}
}
