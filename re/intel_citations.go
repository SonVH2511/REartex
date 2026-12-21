package re

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// IntelSource represents one external publication, advisory, dataset, or report
// cited during multi-source intelligence research. Intentionally carries NO
// blanket source-level "verified" boolean: a single publication may contain both
// original first-party observations and secondhand citations, so provenance and
// support/contradiction/limitation semantics are tracked per passage link on IntelClaim.
type IntelSource struct {
	ID             int64     `json:"id"`
	TaskID         int64     `json:"task_id"`
	Title          string    `json:"title"`
	Publisher      string    `json:"publisher"`
	URL            string    `json:"url,omitempty"`
	SourceType     string    `json:"source_type,omitempty"` // vendor_blog | advisory | sandbox | social_post | dataset | news | report | other
	PublishedAt    string    `json:"published_at,omitempty"`
	UpdatedAtSrc   string    `json:"updated_at_src,omitempty"`
	AccessedAt     string    `json:"accessed_at,omitempty"`
	OriginType     string    `json:"origin_type"`                // original_observation | cited_secondary | mixed | unknown
	CitedSourceID  *int64    `json:"cited_source_id,omitempty"`  // linked upstream IntelSource ID on same task when secondary
	CitedSourceRef string    `json:"cited_source_ref,omitempty"` // fallback descriptor if upstream original source was unreachable
	AccessStatus   string    `json:"access_status"`              // full_text_read | excerpt_only | secondary_only | unreachable
	ScopeNote      string    `json:"scope_note,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// IntelEvidenceLink connects an IntelClaim to an exact passage, table, or local
// binary/fact coordinate, recording whether the cited material is an original
// observation or a secondhand citation and whether it supports, contradicts, or
// limits the claim.
type IntelEvidenceLink struct {
	SourceID              *int64 `json:"source_id,omitempty"`
	InternalRef           string `json:"internal_ref,omitempty"`             // e.g. fact:12, finding:4, activity:99, poc:3, annotation:7
	Locator               string `json:"locator"`                            // exact section/table/paragraph/VA/line range
	OriginKind            string `json:"origin_kind"`                        // original_observation | cited_secondary | unknown
	CitedOriginalSourceID *int64 `json:"cited_original_source_id,omitempty"` // original source ID when origin_kind == cited_secondary
	CitedOriginalRef      string `json:"cited_original_ref,omitempty"`       // external original source reference when upstream is not stored as an IntelSource row
	Relation              string `json:"relation"`                           // supports | contradicts | limits
	Excerpt               string `json:"excerpt,omitempty"`
}

// ObservationProvenanceSummary breaks down independent supporting observations
// for a claim alongside any supporting links whose upstream origin is unknown
// (and therefore excluded from the confirmed independent observation count).
type ObservationProvenanceSummary struct {
	IndependentCount          int      `json:"independent_observation_count"`
	IndependentOriginKeys     []string `json:"independent_origin_keys,omitempty"`
	UnresolvedSupportingLinks int      `json:"unresolved_supporting_links,omitempty"`
	ProvenanceLimits          []string `json:"provenance_limits,omitempty"`
}

// IntelClaim stores one scoped, evidence-linked analytical claim with explicit
// subject, timeframe, applicability scope, analytic confidence, rationale, and
// revision triggers.
type IntelClaim struct {
	ID              int64               `json:"id"`
	TaskID          int64               `json:"task_id"`
	Statement       string              `json:"statement"`
	Subject         string              `json:"subject"`
	Timeframe       string              `json:"timeframe,omitempty"`
	Scope           string              `json:"scope"`
	Confidence      string              `json:"confidence"` // high | moderate | low | insufficient
	Rationale       string              `json:"rationale"`
	RevisionTrigger string              `json:"revision_trigger,omitempty"`
	Category                    string              `json:"category"` // sample_direct | external_context | synthesis
	EvidenceLinks               []IntelEvidenceLink `json:"evidence_links"`
	IndependentObservationCount *int                `json:"independent_observation_count,omitempty"`
	UnresolvedSupportingLinks   int                 `json:"unresolved_supporting_links,omitempty"`
	ProvenanceLimits            []string            `json:"provenance_limits,omitempty"`
	CreatedAt                   time.Time           `json:"created_at"`
	UpdatedAt                   time.Time           `json:"updated_at"`
}

// CitationMapEntry maps one human-readable footnote number ([1], [2], ...) back
// to its exact external source metadata or internal evidence reference.
type CitationMapEntry struct {
	Number       int    `json:"number"`
	InternalRef  string `json:"internal_ref"` // e.g. src:3, claim:5, fact:12, finding:4
	Kind         string `json:"kind"`         // source | claim | fact | finding | activity | poc | annotation
	Label        string `json:"label"`
	URL          string `json:"url,omitempty"`
	PublishedAt  string `json:"published_at,omitempty"`
	UpdatedAtSrc string `json:"updated_at_src,omitempty"`
	AccessedAt   string `json:"accessed_at,omitempty"`
	OriginType   string `json:"origin_type,omitempty"`
	AccessStatus string `json:"access_status,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Missing      bool   `json:"missing,omitempty"`
}

// CitationIssue describes one actionable citation integrity finding with an
// optional 1-based line number so analysts can pinpoint and fix broken links.
type CitationIssue struct {
	Kind    string `json:"kind"`
	Line    int    `json:"line,omitempty"`
	Ref     string `json:"ref,omitempty"`
	Message string `json:"message"`
}

// CitationAuditReport summarizes post-edit / post-export citation integrity checks.
// Structural verification checks marker counts, reference rows, URLs, and [N] -> internal_ref
// mappings; it does not semantically verify prose equivalence against the cited passage.
type CitationAuditReport struct {
	OK                     bool               `json:"ok"`
	CitationCount          int                `json:"citation_count"`
	Mapping                []CitationMapEntry `json:"mapping,omitempty"`
	BrokenInternalRefs     []string           `json:"broken_internal_refs,omitempty"`
	UnresolvedNumbers      []int              `json:"unresolved_numbers,omitempty"`
	UnusedReferenceNumbers []int              `json:"unused_reference_numbers,omitempty"`
	RawInternalTokens      []string           `json:"raw_internal_tokens,omitempty"`
	BrokenClaimLinks       []string           `json:"broken_claim_links,omitempty"`
	BrokenSourceChains     []string           `json:"broken_source_chains,omitempty"`
	MissingInExport        []int              `json:"missing_in_export,omitempty"`
	ExportDiscrepancies    []string           `json:"export_discrepancies,omitempty"`
	Issues                 []CitationIssue    `json:"issues,omitempty"`
	Warnings               []string           `json:"warnings,omitempty"`
	VerificationLimits     string             `json:"verification_limits,omitempty"`
}

// NormalizeIntelOriginType normalizes source-level origin provenance.
func NormalizeIntelOriginType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "original_observation", "original", "primary", "direct":
		return "original_observation"
	case "cited_secondary", "secondary", "reprint", "cited":
		return "cited_secondary"
	case "mixed", "both":
		return "mixed"
	default:
		return "unknown"
	}
}

// NormalizeIntelAccessStatus normalizes how much of a source the analyst actually read.
func NormalizeIntelAccessStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "full_text_read", "full", "read":
		return "full_text_read"
	case "excerpt_only", "excerpt", "partial":
		return "excerpt_only"
	case "secondary_only", "via_secondary":
		return "secondary_only"
	case "unreachable", "paywalled", "missing":
		return "unreachable"
	default:
		return "full_text_read"
	}
}

// NormalizeIntelLinkOrigin normalizes passage-level origin provenance.
func NormalizeIntelLinkOrigin(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "original_observation", "original", "primary", "direct":
		return "original_observation", true
	case "cited_secondary", "secondary", "cited", "reprint":
		return "cited_secondary", true
	case "unknown", "unspecified", "unclear", "unattributed":
		return "unknown", true
	default:
		return "", false
	}
}

// NormalizeIntelLinkRelation normalizes how a passage relates to a claim.
func NormalizeIntelLinkRelation(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "supports", "support":
		return "supports", true
	case "contradicts", "contradict", "refutes", "conflicts":
		return "contradicts", true
	case "limits", "limit", "qualifies", "bounds", "corrects":
		return "limits", true
	default:
		return "", false
	}
}

// NormalizeIntelConfidence normalizes analytic confidence for a claim.
func NormalizeIntelConfidence(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "high":
		return "high", true
	case "moderate", "medium":
		return "moderate", true
	case "low":
		return "low", true
	case "insufficient", "unknown", "undetermined":
		return "insufficient", true
	default:
		return "", false
	}
}

// NormalizeIntelClaimCategory normalizes evidence-tier separation on a claim.
func NormalizeIntelClaimCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "sample_direct", "sample", "binary", "direct":
		return "sample_direct"
	case "external_context", "external", "cti", "public":
		return "external_context"
	default:
		return "synthesis"
	}
}

// NormalizeIntelSourceType normalizes an explicit external-source category.
// Returns "" when raw is empty so callers can fall back to InferIntelSourceType.
func NormalizeIntelSourceType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "vendor_blog", "blog", "research_blog", "research":
		return "vendor_blog"
	case "advisory", "cve", "cert", "bulletin", "press_release":
		return "advisory"
	case "sandbox", "ti_lookup", "malware_repo", "virustotal", "vt", "sample_repo":
		return "sandbox"
	case "social_post", "social", "tweet", "thread", "telegram", "forum":
		return "social_post"
	case "dataset", "feed", "kev", "ioc_list", "github", "repo":
		return "dataset"
	case "news", "media", "article", "press":
		return "news"
	case "report", "whitepaper", "pdf", "paper":
		return "report"
	case "other":
		return "other"
	default:
		return "other"
	}
}

// InferIntelSourceType derives a best-effort category from URL, publisher, and title
// for legacy or uncategorized IntelSource rows.
func InferIntelSourceType(rawURL, publisher, title string) string {
	uLow := strings.ToLower(strings.TrimSpace(rawURL))
	host := ""
	path := ""
	if uLow != "" {
		if parsed, err := url.Parse(uLow); err == nil {
			host = strings.ToLower(parsed.Hostname())
			path = strings.ToLower(parsed.Path)
		}
	}
	pubLow := strings.ToLower(strings.TrimSpace(publisher))
	titleLow := strings.ToLower(strings.TrimSpace(title))

	sandboxHosts := []string{
		"virustotal.com", "bazaar.abuse.ch", "threatfox.abuse.ch", "urlhaus.abuse.ch",
		"tria.ge", "any.run", "hybrid-analysis.com", "joesandbox.com", "otx.alienvault.com",
		"threat.zone", "koodous.com", "shodan.io", "censys.io", "intezer.com", "unpac.me",
		"malshare.com", "malwarebazaar", "sandbox",
	}
	for _, h := range sandboxHosts {
		if strings.Contains(host, h) || strings.Contains(pubLow, h) {
			return "sandbox"
		}
	}

	socialHosts := []string{
		"x.com", "twitter.com", "t.me", "telegram.", "mastodon.", "infosec.exchange",
		"bsky.app", "reddit.com", "linkedin.com", "facebook.com",
	}
	for _, h := range socialHosts {
		if host == h || strings.HasSuffix(host, "."+h) || strings.Contains(host, h) {
			return "social_post"
		}
	}

	if strings.Contains(host, "raw.githubusercontent.com") ||
		strings.Contains(host, "github.com") ||
		strings.Contains(host, "ipdeny.com") ||
		strings.Contains(path, "kev") ||
		strings.HasSuffix(path, ".json") ||
		strings.HasSuffix(path, ".csv") ||
		strings.Contains(titleLow, "kev") ||
		strings.Contains(titleLow, "dataset") {
		return "dataset"
	}

	if strings.Contains(host, "msrc.microsoft.com") ||
		strings.Contains(host, "cisa.gov") ||
		strings.Contains(host, "nvd.nist.gov") ||
		strings.Contains(host, "cve.org") ||
		strings.Contains(host, "cert.") ||
		strings.Contains(path, "/advisories") ||
		strings.Contains(path, "/advisory") ||
		strings.Contains(path, "/update-guide/vulnerability") ||
		strings.Contains(path, "/press-centrum") ||
		strings.Contains(path, "/press-release") ||
		strings.Contains(titleLow, "advisory") ||
		strings.Contains(titleLow, "update guide") {
		return "advisory"
	}

	newsHosts := []string{
		"securityaffairs.com", "bleepingcomputer.com", "thehackernews.com",
		"therecord.media", "darkreading.com", "krebsonsecurity.com", "nhandan.vn",
		"reuters.com", "wired.com", "arstechnica.com", "cybernews.com", "infosecurity-magazine.com",
	}
	for _, h := range newsHosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return "news"
		}
	}

	if strings.HasSuffix(path, ".pdf") || strings.Contains(titleLow, "whitepaper") {
		return "report"
	}

	if strings.Contains(path, "/blog") ||
		strings.Contains(path, "/research") ||
		strings.Contains(path, "/posts/") ||
		strings.Contains(path, "/vulntracking") ||
		strings.HasPrefix(host, "unit42.") ||
		strings.HasPrefix(host, "blog.") ||
		strings.HasPrefix(host, "labs.") ||
		strings.Contains(host, "eset.com") ||
		strings.Contains(host, "microsoft.com") ||
		strings.Contains(host, "crowdsec.net") ||
		strings.Contains(host, "acronis.com") ||
		strings.Contains(host, "darktrace.com") ||
		strings.Contains(host, "huntress.com") ||
		strings.Contains(host, "securelist.com") ||
		strings.Contains(host, "welivesecurity.com") ||
		strings.Contains(host, "sentinelone.com") ||
		strings.Contains(host, "crowdstrike.com") ||
		strings.Contains(host, "talosintelligence.com") {
		return "vendor_blog"
	}

	return "other"
}

// ValidateAndNormalizeIntelSource validates and normalizes an IntelSource before persistence.
func ValidateAndNormalizeIntelSource(src IntelSource) (IntelSource, error) {
	src.Title = strings.TrimSpace(src.Title)
	src.Publisher = strings.TrimSpace(src.Publisher)
	src.URL = strings.TrimSpace(src.URL)
	src.SourceType = NormalizeIntelSourceType(src.SourceType)
	src.PublishedAt = strings.TrimSpace(src.PublishedAt)
	src.UpdatedAtSrc = strings.TrimSpace(src.UpdatedAtSrc)
	src.AccessedAt = strings.TrimSpace(src.AccessedAt)
	src.CitedSourceRef = strings.TrimSpace(src.CitedSourceRef)
	src.ScopeNote = strings.TrimSpace(src.ScopeNote)

	if src.Title == "" {
		return src, errors.New("intel source title is required")
	}
	if src.Publisher == "" {
		return src, errors.New("intel source publisher is required")
	}
	if src.URL != "" {
		u, err := url.Parse(src.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
			return src, fmt.Errorf("intel source url must be a valid http(s) URL: %q", src.URL)
		}
	}
	if src.SourceType == "" {
		src.SourceType = InferIntelSourceType(src.URL, src.Publisher, src.Title)
	}
	src.OriginType = NormalizeIntelOriginType(src.OriginType)
	src.AccessStatus = NormalizeIntelAccessStatus(src.AccessStatus)
	if src.CitedSourceID != nil && *src.CitedSourceID <= 0 {
		src.CitedSourceID = nil
	}
	if src.ID > 0 && src.CitedSourceID != nil && *src.CitedSourceID == src.ID {
		return src, errors.New("intel source cannot cite itself")
	}
	return src, nil
}

// ValidateAndNormalizeIntelClaim validates and normalizes an IntelClaim and its evidence links.
func ValidateAndNormalizeIntelClaim(cl IntelClaim) (IntelClaim, error) {
	cl.Statement = strings.TrimSpace(cl.Statement)
	cl.Subject = strings.TrimSpace(cl.Subject)
	cl.Timeframe = strings.TrimSpace(cl.Timeframe)
	cl.Scope = strings.TrimSpace(cl.Scope)
	cl.Rationale = strings.TrimSpace(cl.Rationale)
	cl.RevisionTrigger = strings.TrimSpace(cl.RevisionTrigger)
	cl.Category = NormalizeIntelClaimCategory(cl.Category)

	if cl.Statement == "" {
		return cl, errors.New("intel claim statement is required")
	}
	if cl.Subject == "" {
		return cl, errors.New("intel claim subject is required")
	}
	if cl.Scope == "" {
		return cl, errors.New("intel claim scope is required")
	}
	if strings.TrimSpace(cl.Confidence) == "" {
		cl.Confidence = "moderate"
	} else {
		normConf, ok := NormalizeIntelConfidence(cl.Confidence)
		if !ok {
			return cl, fmt.Errorf("invalid intel claim confidence %q (expected high|moderate|low|insufficient)", cl.Confidence)
		}
		cl.Confidence = normConf
	}
	if cl.Rationale == "" {
		return cl, errors.New("intel claim rationale is required")
	}
	if len(cl.EvidenceLinks) == 0 {
		return cl, errors.New("intel claim requires at least one evidence_link")
	}
	links := make([]IntelEvidenceLink, 0, len(cl.EvidenceLinks))
	for i, lk := range cl.EvidenceLinks {
		lk.InternalRef = strings.TrimSpace(lk.InternalRef)
		lk.Locator = strings.TrimSpace(lk.Locator)
		lk.Excerpt = strings.TrimSpace(lk.Excerpt)
		lk.CitedOriginalRef = strings.TrimSpace(lk.CitedOriginalRef)
		if lk.SourceID != nil && *lk.SourceID <= 0 {
			lk.SourceID = nil
		}
		if lk.CitedOriginalSourceID != nil && *lk.CitedOriginalSourceID <= 0 {
			lk.CitedOriginalSourceID = nil
		}
		if lk.SourceID == nil && lk.InternalRef == "" {
			return cl, fmt.Errorf("evidence_links[%d] must specify source_id or internal_ref", i)
		}
		if lk.SourceID != nil && lk.Locator == "" {
			return cl, fmt.Errorf("evidence_links[%d] referencing source_id=%d requires a specific passage/table locator", i, *lk.SourceID)
		}
		orig, ok := NormalizeIntelLinkOrigin(lk.OriginKind)
		if !ok {
			return cl, fmt.Errorf("evidence_links[%d] invalid origin_kind %q (expected original_observation|cited_secondary|unknown)", i, lk.OriginKind)
		}
		lk.OriginKind = orig
		rel, ok := NormalizeIntelLinkRelation(lk.Relation)
		if !ok {
			return cl, fmt.Errorf("evidence_links[%d] invalid relation %q (expected supports|contradicts|limits)", i, lk.Relation)
		}
		lk.Relation = rel
		links = append(links, lk)
	}
	cl.EvidenceLinks = links
	return cl, nil
}

func normalizeOriginRef(raw string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(raw)), " "))
}

// AnalyzeSupportingObservations resolves per-link provenance for every supporting
// evidence link on a claim. Links with relation "contradicts" or "limits" never
// contribute to supporting counts.
//
// Resolution rules per supporting link:
//  1. Passage-level origin_kind == "unknown" is excluded from confirmed independent
//     observations and recorded under UnresolvedSupportingLinks / ProvenanceLimits.
//  2. Passage-level origin_kind == "original_observation" resolves directly to that
//     source/internal ref, preserving direct observations inside mixed articles
//     separately from secondhand citations in the same article.
//  3. Passage-level origin_kind == "cited_secondary" resolves link-level origin first
//     (cited_original_source_id -> walk cited_source_id chain, or cited_original_ref),
//     then walks the source's cited_source_id chain and inspects cited_source_ref at
//     the end of the chain. If no upstream original source or external reference can
//     be identified, the link is NOT counted as an independent observation and is
//     recorded as an explicit provenance limit.
func AnalyzeSupportingObservations(claim IntelClaim, sourcesByID map[int64]IntelSource) ObservationProvenanceSummary {
	seen := map[string]struct{}{}
	var out ObservationProvenanceSummary
	limitSeen := map[string]bool{}
	addLimit := func(msg string) {
		if !limitSeen[msg] {
			limitSeen[msg] = true
			out.ProvenanceLimits = append(out.ProvenanceLimits, msg)
		}
	}

	for _, lk := range claim.EvidenceLinks {
		if lk.Relation != "supports" {
			continue
		}
		origKind := lk.OriginKind
		if origKind == "" {
			origKind = "unknown"
		}
		if lk.SourceID == nil {
			if lk.InternalRef == "" {
				continue
			}
			if origKind == "unknown" {
				out.UnresolvedSupportingLinks++
				addLimit(fmt.Sprintf("%s: origin_kind is unknown", lk.InternalRef))
				continue
			}
			seen["int:"+strings.ToLower(strings.TrimSpace(lk.InternalRef))] = struct{}{}
			continue
		}

		srcID := *lk.SourceID
		// When the task's source inventory is supplied (even empty), a link whose carrier
		// source_id was deleted/missing has broken passage traceability — regardless of
		// whether it was original_observation or cited_secondary with a fallback origin ref.
		if sourcesByID != nil {
			if _, exists := sourcesByID[srcID]; !exists {
				out.UnresolvedSupportingLinks++
				addLimit(fmt.Sprintf("src:%d (%s): referenced source no longer exists in task", srcID, lk.Locator))
				continue
			}
		}
		switch origKind {
		case "unknown":
			out.UnresolvedSupportingLinks++
			addLimit(fmt.Sprintf("src:%d (%s): passage origin is unknown", srcID, lk.Locator))
		case "original_observation":
			// Direct observation on this specific passage — stays distinct even when
			// the parent IntelSource has origin_type="mixed" and cites others elsewhere.
			seen[fmt.Sprintf("src:%d", srcID)] = struct{}{}
		case "cited_secondary":
			if key, ok := resolveSecondaryOriginKey(srcID, lk, sourcesByID); ok {
				seen[key] = struct{}{}
			} else {
				out.UnresolvedSupportingLinks++
				addLimit(fmt.Sprintf("src:%d (%s): cited_secondary link lacks identifiable upstream origin", srcID, lk.Locator))
			}
		default:
			out.UnresolvedSupportingLinks++
			addLimit(fmt.Sprintf("src:%d (%s): unrecognized origin_kind %q", srcID, lk.Locator, origKind))
		}
	}

	if len(seen) > 0 {
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.IndependentOriginKeys = keys
		out.IndependentCount = len(keys)
	}
	return out
}

// CountIndependentObservations counts confirmed distinct supporting observation
// origins for a claim (deduplicating secondary reprints across both ID chains and
// external cited_source_ref strings, and excluding unknown/unattributed origins).
func CountIndependentObservations(claim IntelClaim, sourcesByID map[int64]IntelSource) int {
	return AnalyzeSupportingObservations(claim, sourcesByID).IndependentCount
}

func resolveSecondaryOriginKey(srcID int64, lk IntelEvidenceLink, sourcesByID map[int64]IntelSource) (string, bool) {
	// 1. Link-level explicit upstream IntelSource ID takes top priority, then follows the chain
	//    using the exact same terminal-source verification rule as source-level chains.
	if lk.CitedOriginalSourceID != nil && *lk.CitedOriginalSourceID > 0 {
		if *lk.CitedOriginalSourceID == srcID {
			return "", false
		}
		return resolveUpstreamChainKey(*lk.CitedOriginalSourceID, srcID, sourcesByID)
	}

	// 2. Link-level explicit external reference (for mixed articles citing unstored originals).
	if ref := normalizeOriginRef(lk.CitedOriginalRef); ref != "" {
		return "ext:" + ref, true
	}

	// 3. Walk source-level cited_source_id chain from srcID using the exact same terminal rule.
	return resolveUpstreamChainKey(srcID, srcID, sourcesByID)
}

// resolveUpstreamChainKey walks cited_source_id pointers from startID and applies one
// unified terminal provenance check so source-level and claim-level declarations of the
// same citation relation always yield identical independent/unresolved counts.
func resolveUpstreamChainKey(startID, citingSrcID int64, sourcesByID map[int64]IntelSource) (string, bool) {
	termID, termSrc, hasTerm, cycled := walkCitationChain(startID, sourcesByID)
	if cycled || termID <= 0 || !hasTerm {
		return "", false
	}
	// If the terminal record names an external upstream original (e.g. an unstored primary survey),
	// key by that canonical external reference even when the terminal record itself is secondary/unknown.
	if ref := normalizeOriginRef(termSrc.CitedSourceRef); ref != "" {
		return "ext:" + ref, true
	}
	// A cited_secondary link cannot resolve to the citing article itself without a named external ref.
	if termID == citingSrcID {
		return "", false
	}
	// Only a terminal source that itself carries direct observations (original_observation or mixed)
	// can substantiate an independent observation without an explicit external CitedSourceRef.
	origin := NormalizeIntelOriginType(termSrc.OriginType)
	if origin != "original_observation" && origin != "mixed" {
		return "", false
	}
	return fmt.Sprintf("src:%d", termID), true
}

func walkCitationChain(startID int64, sourcesByID map[int64]IntelSource) (terminalID int64, terminalSrc IntelSource, hasTerminal bool, cycled bool) {
	cur := startID
	visited := map[int64]bool{}
	for cur > 0 {
		if visited[cur] {
			return cur, IntelSource{}, false, true
		}
		visited[cur] = true
		src, ok := sourcesByID[cur]
		if !ok {
			return cur, IntelSource{}, false, false
		}
		if src.CitedSourceID == nil || *src.CitedSourceID <= 0 {
			return cur, src, true, false
		}
		cur = *src.CitedSourceID
	}
	return 0, IntelSource{}, false, false
}

// ---- Citation Rendering & Post-Edit / Post-Export Validation ----

var (
	// Matches wrapped or bare internal citation tokens:
	//   (ref: fact:12)  |  (tham chiếu: src:3)  |  [fact:12]  |  `fact:12`  |  src:3
	reWrappedInternalRef = regexp.MustCompile(`(?i)(?:\(\s*(?:ref|tham\s+chiếu|nguồn|source)\s*:\s*` +
		`(?:` + "`" + `)?(src|claim|fact|finding|activity|poc|annotation):(\d+)(?:` + "`" + `)?\s*\)|` +
		`\[\s*(src|claim|fact|finding|activity|poc|annotation):(\d+)\s*\]|` +
		"`(src|claim|fact|finding|activity|poc|annotation):(\\d+)`|" +
		`\b(src|claim|fact|finding|activity|poc|annotation):(\d+)\b)`)

	reNumericCitation   = regexp.MustCompile(`\[(\d{1,3})\]`)
	reInlineCodeSpan    = regexp.MustCompile("`[^`]+`")
	reRefTableRowNumber = regexp.MustCompile(`^\|\s*(?:` + "`" + `)?\[(\d{1,3})\](?:` + "`" + `)?\s*\|`)
	reMultiInlineSpace  = regexp.MustCompile(`[ \t]{2,}`)
	reSpaceBeforePunct  = regexp.MustCompile(`[ \t]+([,.;:!?])`)
	reEmptyParens       = regexp.MustCompile(`\(\s*[,; ]*\s*\)`)
)

// NormalizeCitationStyle maps an optional caller citation style to "client" or "audit".
// Defaults to "audit" when empty so existing traceability callers remain unchanged.
func NormalizeCitationStyle(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "client", "clean", "minimal":
		return "client"
	default:
		return "audit"
	}
}

// CitationRenderContext provides read-only lookup maps used to convert opaque
// internal evidence tokens into readable [1], [2] footnotes plus a reference table.
type CitationRenderContext struct {
	Sources      []IntelSource
	Claims       []IntelClaim
	FactsByID    map[int64]string
	FindingsByID map[int64]string
	KnownRefs    map[string]bool // optional additional valid internal refs (activity:N, poc:N, annotation:N)
	Language     string          // "vi" | "en"
	Style        string          // "audit" (default, 5-col trace table) | "client" (clean source+URL table, strips internal refs)
}

const (
	traceHeadingVI     = "## Nguồn tham khảo và đối chiếu bằng chứng"
	traceHeadingEN     = "## References and Evidence Traceability"
	clientRefHeadingVI = "## Tài liệu tham khảo"
	clientRefHeadingEN = "## References"
)

func splitReportAndTraceSection(markdown string) (body string, traceSection string, hasTrace bool) {
	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")
	inFence := false
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		low := strings.ToLower(trim)
		if strings.HasPrefix(low, "## nguồn tham khảo") ||
			strings.HasPrefix(low, "## tài liệu tham khảo") ||
			strings.HasPrefix(low, "## references and evidence traceability") ||
			strings.HasPrefix(low, "## references") {
			return strings.Join(lines[:i], "\n"), strings.Join(lines[i:], "\n"), true
		}
	}
	return strings.Join(lines, "\n"), "", false
}

func extractMatchedRef(m []string) (kind string, id int64, canonical string) {
	for i := 1; i+1 < len(m); i += 2 {
		if m[i] != "" && m[i+1] != "" {
			k := strings.ToLower(m[i])
			n, _ := strconv.ParseInt(m[i+1], 10, 64)
			return k, n, fmt.Sprintf("%s:%d", k, n)
		}
	}
	return "", 0, ""
}

func buildCitationLookup(ctx CitationRenderContext) (map[int64]IntelSource, map[int64]IntelClaim) {
	srcMap := make(map[int64]IntelSource, len(ctx.Sources))
	for _, s := range ctx.Sources {
		if s.ID > 0 {
			srcMap[s.ID] = s
		}
	}
	claimMap := make(map[int64]IntelClaim, len(ctx.Claims))
	for _, c := range ctx.Claims {
		if c.ID > 0 {
			claimMap[c.ID] = c
		}
	}
	return srcMap, claimMap
}

func resolveCitationEntry(num int, kind string, id int64, canonical string, ctx CitationRenderContext, srcMap map[int64]IntelSource, claimMap map[int64]IntelClaim) CitationMapEntry {
	e := CitationMapEntry{
		Number:      num,
		InternalRef: canonical,
		Kind:        kind,
	}
	switch kind {
	case "src":
		if s, ok := srcMap[id]; ok {
			e.Kind = "source"
			e.Label = s.Title
			if s.Publisher != "" {
				e.Label = fmt.Sprintf("%s — %s", s.Title, s.Publisher)
			}
			e.URL = s.URL
			e.PublishedAt = s.PublishedAt
			e.UpdatedAtSrc = s.UpdatedAtSrc
			e.AccessedAt = s.AccessedAt
			e.OriginType = s.OriginType
			e.AccessStatus = s.AccessStatus
			e.Scope = s.ScopeNote
			return e
		}
		e.Kind = "source"
		e.Label = fmt.Sprintf("Missing source record (%s)", canonical)
		e.Missing = true
		return e
	case "claim":
		if c, ok := claimMap[id]; ok {
			e.Label = fmt.Sprintf("[%s] %s", c.Confidence, truncCiteText(c.Statement, 120))
			e.Scope = c.Scope
			e.OriginType = c.Category
			return e
		}
		e.Label = fmt.Sprintf("Missing claim record (%s)", canonical)
		e.Missing = true
		return e
	case "fact":
		if sum, ok := ctx.FactsByID[id]; ok {
			e.Label = truncCiteText(sum, 120)
			e.OriginType = "direct_record"
			return e
		}
		if ctx.KnownRefs[canonical] {
			e.Label = fmt.Sprintf("Recorded task fact (%s)", canonical)
			e.OriginType = "direct_record"
			return e
		}
		e.Label = fmt.Sprintf("Unresolved fact record (%s)", canonical)
		e.Missing = true
		return e
	case "finding":
		if sum, ok := ctx.FindingsByID[id]; ok {
			e.Label = truncCiteText(sum, 120)
			e.OriginType = "direct_record"
			return e
		}
		if ctx.KnownRefs[canonical] {
			e.Label = fmt.Sprintf("Recorded task finding (%s)", canonical)
			e.OriginType = "direct_record"
			return e
		}
		e.Label = fmt.Sprintf("Unresolved finding record (%s)", canonical)
		e.Missing = true
		return e
	default:
		if ctx.KnownRefs[canonical] {
			e.Label = fmt.Sprintf("Task evidence record (%s)", canonical)
			e.OriginType = "direct_record"
			return e
		}
		e.Label = fmt.Sprintf("Unresolved evidence record (%s)", canonical)
		e.Missing = true
		return e
	}
}

func truncCiteText(s string, maxChars int) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	return string(r[:maxChars-1]) + "…"
}

// RenderReadableCitations replaces opaque internal references (e.g. fact:12,
// finding:4, src:3, claim:5, "(ref: fact:12)") outside fenced code blocks in the
// report body with sequential human-readable citations [1], [2], ... and appends
// a traceable reference mapping table at the end of the Markdown document.
//
// When the body contains NO raw internal citation tokens, markdown is returned
// byte-for-byte unchanged so existing edited reports are never mutated unexpectedly.
func RenderReadableCitations(markdown string, ctx CitationRenderContext) (string, []CitationMapEntry) {
	body, traceSec, hasTrace := splitReportAndTraceSection(markdown)
	srcMap, claimMap := buildCitationLookup(ctx)

	// Determine highest already-assigned [N] number so newly generated numbers never collide.
	maxNum := 0
	for n := range extractStandaloneCitationCounts(markdown, true) {
		if n > maxNum {
			maxNum = n
		}
	}
	if hasTrace {
		for _, ln := range strings.Split(traceSec, "\n") {
			if m := reRefTableRowNumber.FindStringSubmatch(strings.TrimSpace(ln)); len(m) == 2 {
				if n, err := strconv.Atoi(m[1]); err == nil && n > maxNum {
					maxNum = n
				}
			}
		}
	}

	clientMode := NormalizeCitationStyle(ctx.Style) == "client"
	assigned := map[string]int{}
	var entries []CitationMapEntry

	tidyStrippedLine := func(orig, cur string) string {
		indentLen := 0
		for indentLen < len(orig) && (orig[indentLen] == ' ' || orig[indentLen] == '\t') {
			indentLen++
		}
		indent := orig[:indentLen]
		rest := cur[min(indentLen, len(cur)):]
		rest = reEmptyParens.ReplaceAllString(rest, "")
		rest = reSpaceBeforePunct.ReplaceAllString(rest, "$1")
		rest = reMultiInlineSpace.ReplaceAllString(rest, " ")
		rest = strings.TrimRight(rest, " \t")
		rest = strings.TrimLeft(rest, " ")
		return indent + rest
	}

	lines := strings.Split(body, "\n")
	inFence := false
	replacedAny := false
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		// Never alter Markdown image URLs (`![alt](assets/...)`).
		if strings.HasPrefix(strings.TrimSpace(ln), "![") {
			continue
		}
		strippedOnLine := false
		updated := reWrappedInternalRef.ReplaceAllStringFunc(ln, func(tok string) string {
			m := reWrappedInternalRef.FindStringSubmatch(tok)
			kind, id, canonical := extractMatchedRef(m)
			if canonical == "" {
				return tok
			}
			if clientMode {
				if kind == "src" {
					if num, exists := assigned[canonical]; exists {
						replacedAny = true
						return fmt.Sprintf("[%d]", num)
					}
					entry := resolveCitationEntry(maxNum+1, kind, id, canonical, ctx, srcMap, claimMap)
					if entry.Missing {
						// Keep unresolved source tokens intact so ValidateReportCitations fails closed.
						return tok
					}
					maxNum++
					entry.Number = maxNum
					assigned[canonical] = maxNum
					entries = append(entries, entry)
					replacedAny = true
					return fmt.Sprintf("[%d]", maxNum)
				}
				// Strip resolved internal-only tokens (fact/finding/claim/activity/poc/annotation)
				// from client prose; leave missing refs intact so validation flags typos.
				entry := resolveCitationEntry(0, kind, id, canonical, ctx, srcMap, claimMap)
				if entry.Missing {
					return tok
				}
				replacedAny = true
				strippedOnLine = true
				return ""
			}
			replacedAny = true
			num, exists := assigned[canonical]
			if !exists {
				maxNum++
				num = maxNum
				assigned[canonical] = num
				entries = append(entries, resolveCitationEntry(num, kind, id, canonical, ctx, srcMap, claimMap))
			}
			return fmt.Sprintf("[%d]", num)
		})
		if strippedOnLine {
			updated = tidyStrippedLine(ln, updated)
		}
		lines[i] = updated
	}

	if !replacedAny {
		return markdown, nil
	}

	newBody := strings.Join(lines, "\n")
	vi := strings.ToLower(strings.TrimSpace(ctx.Language)) != "en"

	if len(entries) == 0 {
		if hasTrace {
			return strings.TrimRight(newBody, "\n") + "\n\n" + strings.TrimRight(traceSec, "\n") + "\n", nil
		}
		return newBody, nil
	}

	var tbl strings.Builder
	if !hasTrace {
		if clientMode {
			if vi {
				tbl.WriteString("\n\n" + clientRefHeadingVI + "\n\n")
				tbl.WriteString("| Mã | Nguồn | Liên kết |\n")
				tbl.WriteString("| --- | --- | --- |\n")
			} else {
				tbl.WriteString("\n\n" + clientRefHeadingEN + "\n\n")
				tbl.WriteString("| Ref | Source | Link |\n")
				tbl.WriteString("| --- | --- | --- |\n")
			}
		} else if vi {
			tbl.WriteString("\n\n" + traceHeadingVI + "\n\n")
			tbl.WriteString("| Mã | Nguồn / Tọa độ | Phân loại & Phạm vi | Thời điểm | Mã truy ngược |\n")
			tbl.WriteString("| --- | --- | --- | --- | --- |\n")
		} else {
			tbl.WriteString("\n\n" + traceHeadingEN + "\n\n")
			tbl.WriteString("| Ref | Source / Coordinate | Provenance & Scope | Dates | Trace Key |\n")
			tbl.WriteString("| --- | --- | --- | --- | --- |\n")
		}
	} else {
		tbl.WriteString("\n\n" + strings.TrimRight(traceSec, "\n") + "\n")
	}

	escCell := func(s string) string {
		s = strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|")
		s = strings.ReplaceAll(s, "\n", " ")
		if s == "" {
			return "—"
		}
		return s
	}
	for _, e := range entries {
		if clientMode {
			fmt.Fprintf(&tbl, "| `[%d]` | %s | %s |\n",
				e.Number, escCell(e.Label), escCell(e.URL))
			continue
		}
		srcDesc := e.Label
		if e.URL != "" {
			srcDesc = fmt.Sprintf("[%s](%s)", e.Label, e.URL)
		}
		prov := e.OriginType
		if e.AccessStatus != "" && e.AccessStatus != "full_text_read" {
			prov = prov + " (" + e.AccessStatus + ")"
		}
		if e.Scope != "" {
			if prov != "" {
				prov += "; " + truncCiteText(e.Scope, 90)
			} else {
				prov = truncCiteText(e.Scope, 90)
			}
		}
		var dateParts []string
		if e.PublishedAt != "" {
			dateParts = append(dateParts, "pub: "+e.PublishedAt)
		}
		if e.UpdatedAtSrc != "" {
			dateParts = append(dateParts, "upd: "+e.UpdatedAtSrc)
		}
		if e.AccessedAt != "" {
			dateParts = append(dateParts, "acc: "+e.AccessedAt)
		}
		dateStr := strings.Join(dateParts, ", ")
		fmt.Fprintf(&tbl, "| `[%d]` | %s | %s | %s | `%s` |\n",
			e.Number, escCell(srcDesc), escCell(prov), escCell(dateStr), e.InternalRef)
	}

	out := strings.TrimRight(newBody, "\n") + tbl.String()
	return out, entries
}

const citationVerificationLimitsNote = "Structural verification checks numeric citation counts in body prose (excluding code spans/fences), presence of matching reference rows, URLs, and [N] -> internal_ref mappings in exported ZIP/DOCX text; it does not verify semantic fidelity between prose statements and the cited passage."

var reURLInText = regexp.MustCompile(`https?://[^\s)\]|>"']+`)

func isCiteIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// extractStandaloneCitationCounts counts standalone numeric citations [N] (1..999)
// in text while ignoring fenced code blocks, image lines, inline backtick spans,
// identifier subscript expressions like argv[1] / buf[0], and markdown links [1](url).
func extractStandaloneCitationCounts(text string, stripMarkdownCode bool) map[int]int {
	counts := map[int]int{}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	inFence := false
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if stripMarkdownCode && strings.HasPrefix(trim, "![") {
			continue
		}
		scan := ln
		if stripMarkdownCode {
			scan = reInlineCodeSpan.ReplaceAllString(scan, " ")
		}
		for _, idx := range reNumericCitation.FindAllStringSubmatchIndex(scan, -1) {
			start, end := idx[0], idx[1]
			if start > 0 && isCiteIdentByte(scan[start-1]) {
				// Identifier subscript such as argv[1] or arr[2] — never treat as citation.
				continue
			}
			if end < len(scan) && scan[end] == '(' {
				// Markdown hyperlink label [1](https://...) — not a bare footnote.
				continue
			}
			numStr := scan[idx[2]:idx[3]]
			if n, err := strconv.Atoi(numStr); err == nil && n > 0 {
				counts[n]++
			}
		}
	}
	return counts
}

// splitExportedBodyAndReferences splits exported Markdown OR structured DOCX plain text
// into body prose and the trailing reference/traceability section.
func splitExportedBodyAndReferences(exportedText string) (body string, refSec string, hasRef bool) {
	lines := strings.Split(strings.ReplaceAll(exportedText, "\r\n", "\n"), "\n")
	inFence := false
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		low := strings.ToLower(trim)
		noHash := strings.TrimSpace(strings.TrimLeft(low, "#"))
		isHeading := strings.HasPrefix(low, "## nguồn tham khảo") ||
			strings.HasPrefix(low, "## tài liệu tham khảo") ||
			strings.HasPrefix(low, "## references and evidence traceability") ||
			strings.HasPrefix(low, "## references") ||
			(len([]rune(noHash)) <= 64 && (noHash == "nguồn tham khảo và đối chiếu bằng chứng" ||
				noHash == "nguồn tham khảo" ||
				noHash == "tài liệu tham khảo" ||
				noHash == "references and evidence traceability" ||
				noHash == "references"))
		if isHeading {
			return strings.Join(lines[:i], "\n"), strings.Join(lines[i:], "\n"), true
		}
	}
	return strings.Join(lines, "\n"), "", false
}

type expectedTraceRow struct {
	Number      int
	URL         string
	InternalRef string
}

func parseExpectedTraceRows(traceSec string) []expectedTraceRow {
	if strings.TrimSpace(traceSec) == "" {
		return nil
	}
	var out []expectedTraceRow
	for _, ln := range strings.Split(strings.ReplaceAll(traceSec, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(ln)
		m := reRefTableRowNumber.FindStringSubmatch(trim)
		if len(m) != 2 {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n <= 0 {
			continue
		}
		row := expectedTraceRow{Number: n}
		if u := reURLInText.FindString(trim); u != "" {
			row.URL = strings.TrimRight(u, ".,;)")
		}
		// Prefer the trace key in the last cell if multiple internal refs appear.
		cells := strings.Split(strings.Trim(trim, "|"), "|")
		if len(cells) > 0 {
			lastCell := cells[len(cells)-1]
			if rm := reWrappedInternalRef.FindStringSubmatch(lastCell); len(rm) > 0 {
				_, _, canonical := extractMatchedRef(rm)
				row.InternalRef = canonical
			}
		}
		if row.InternalRef == "" {
			if rm := reWrappedInternalRef.FindStringSubmatch(trim); len(rm) > 0 {
				_, _, canonical := extractMatchedRef(rm)
				row.InternalRef = canonical
			}
		}
		out = append(out, row)
	}
	return out
}

// ValidateReportCitations performs post-edit / post-export verification across:
//  1. Raw unmapped internal tokens left in report body prose,
//  2. Dangling internal refs pointing to nonexistent sources/claims/facts/findings,
//  3. Numeric [N] citations in body prose lacking a row in the traceability table (and unused rows),
//  4. IntelClaim evidence links pointing to nonexistent source IDs,
//  5. IntelSource cited_source_id chains pointing to missing sources or cycles.
func ValidateReportCitations(markdown string, ctx CitationRenderContext) CitationAuditReport {
	srcMap, claimMap := buildCitationLookup(ctx)
	body, traceSec, hasTrace := splitReportAndTraceSection(markdown)

	rep := CitationAuditReport{
		OK:                 true,
		VerificationLimits: citationVerificationLimitsNote,
	}

	// 1. Check IntelSource citation chain integrity (missing targets or cycles).
	for _, s := range ctx.Sources {
		if s.CitedSourceID != nil {
			if _, ok := srcMap[*s.CitedSourceID]; !ok {
				msg := fmt.Sprintf("src:%d -> missing cited_source_id src:%d", s.ID, *s.CitedSourceID)
				rep.BrokenSourceChains = append(rep.BrokenSourceChains, msg)
				rep.Issues = append(rep.Issues, CitationIssue{Kind: "broken_source_chain", Ref: fmt.Sprintf("src:%d", s.ID), Message: msg})
			}
			// Detect cycles
			seen := map[int64]bool{s.ID: true}
			cur := *s.CitedSourceID
			for cur > 0 {
				if seen[cur] {
					msg := fmt.Sprintf("src:%d has circular cited_source_id chain", s.ID)
					rep.BrokenSourceChains = append(rep.BrokenSourceChains, msg)
					rep.Issues = append(rep.Issues, CitationIssue{Kind: "broken_source_chain", Ref: fmt.Sprintf("src:%d", s.ID), Message: msg})
					break
				}
				seen[cur] = true
				next, ok := srcMap[cur]
				if !ok || next.CitedSourceID == nil {
					break
				}
				cur = *next.CitedSourceID
			}
		}
	}

	// 2. Check IntelClaim passage evidence link integrity.
	for _, c := range ctx.Claims {
		for idx, lk := range c.EvidenceLinks {
			if lk.SourceID != nil {
				if _, ok := srcMap[*lk.SourceID]; !ok {
					msg := fmt.Sprintf("claim:%d link[%d] -> missing src:%d", c.ID, idx, *lk.SourceID)
					rep.BrokenClaimLinks = append(rep.BrokenClaimLinks, msg)
					rep.Issues = append(rep.Issues, CitationIssue{Kind: "broken_claim_link", Ref: fmt.Sprintf("claim:%d", c.ID), Message: msg})
				}
			}
			if lk.CitedOriginalSourceID != nil {
				if _, ok := srcMap[*lk.CitedOriginalSourceID]; !ok {
					msg := fmt.Sprintf("claim:%d link[%d] -> missing cited_original_source_id src:%d", c.ID, idx, *lk.CitedOriginalSourceID)
					rep.BrokenClaimLinks = append(rep.BrokenClaimLinks, msg)
					rep.Issues = append(rep.Issues, CitationIssue{Kind: "broken_claim_link", Ref: fmt.Sprintf("claim:%d", c.ID), Message: msg})
				}
			}
		}
	}

	// 3. Inspect body prose (outside code fences and images) for raw internal tokens and [N] references.
	bodyNums := map[int]bool{}
	bodyFirstLine := map[int]int{}
	rawTokensSeen := map[string]bool{}
	brokenInternalSeen := map[string]bool{}
	lines := strings.Split(body, "\n")
	inFence := false
	for i, ln := range lines {
		lineNo := i + 1
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if inFence || strings.HasPrefix(trim, "![") {
			continue
		}
		for _, m := range reWrappedInternalRef.FindAllStringSubmatch(ln, -1) {
			kind, id, canonical := extractMatchedRef(m)
			if canonical == "" {
				continue
			}
			if !rawTokensSeen[canonical] {
				rawTokensSeen[canonical] = true
				rep.RawInternalTokens = append(rep.RawInternalTokens, canonical)
				rep.Issues = append(rep.Issues, CitationIssue{
					Kind:    "raw_internal_token",
					Line:    lineNo,
					Ref:     canonical,
					Message: fmt.Sprintf("line %d: unrendered internal reference %s remains in body prose", lineNo, canonical),
				})
			}
			entry := resolveCitationEntry(0, kind, id, canonical, ctx, srcMap, claimMap)
			if entry.Missing && !brokenInternalSeen[canonical] {
				brokenInternalSeen[canonical] = true
				rep.BrokenInternalRefs = append(rep.BrokenInternalRefs, canonical)
				rep.Issues = append(rep.Issues, CitationIssue{
					Kind:    "broken_internal_ref",
					Line:    lineNo,
					Ref:     canonical,
					Message: fmt.Sprintf("line %d: internal reference %s does not resolve to a stored record", lineNo, canonical),
				})
			}
		}
		for n := range extractStandaloneCitationCounts(ln, true) {
			bodyNums[n] = true
			if _, ok := bodyFirstLine[n]; !ok {
				bodyFirstLine[n] = lineNo
			}
		}
	}

	// 4. Inspect traceability table rows for defined [N] numbers and valid internal trace keys.
	definedNums := map[int]bool{}
	bodyLineOffset := len(lines)
	if hasTrace {
		for j, ln := range strings.Split(traceSec, "\n") {
			lineNo := bodyLineOffset + j + 1
			if m := reRefTableRowNumber.FindStringSubmatch(strings.TrimSpace(ln)); len(m) == 2 {
				if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
					definedNums[n] = true
				}
			}
			for _, m := range reWrappedInternalRef.FindAllStringSubmatch(ln, -1) {
				kind, id, canonical := extractMatchedRef(m)
				if canonical == "" {
					continue
				}
				entry := resolveCitationEntry(0, kind, id, canonical, ctx, srcMap, claimMap)
				if entry.Missing && !brokenInternalSeen[canonical] {
					brokenInternalSeen[canonical] = true
					rep.BrokenInternalRefs = append(rep.BrokenInternalRefs, canonical)
					rep.Issues = append(rep.Issues, CitationIssue{
						Kind:    "broken_internal_ref",
						Line:    lineNo,
						Ref:     canonical,
						Message: fmt.Sprintf("line %d: reference table trace key %s does not resolve to a stored record", lineNo, canonical),
					})
				}
			}
		}
	}

	for n := range bodyNums {
		if !definedNums[n] {
			rep.UnresolvedNumbers = append(rep.UnresolvedNumbers, n)
			lineNo := bodyFirstLine[n]
			rep.Issues = append(rep.Issues, CitationIssue{
				Kind:    "unresolved_number",
				Line:    lineNo,
				Ref:     fmt.Sprintf("[%d]", n),
				Message: fmt.Sprintf("line %d: citation [%d] has no matching entry in the reference table", lineNo, n),
			})
		}
	}
	for n := range definedNums {
		if !bodyNums[n] {
			rep.UnusedReferenceNumbers = append(rep.UnusedReferenceNumbers, n)
		}
	}
	sort.Ints(rep.UnresolvedNumbers)
	sort.Ints(rep.UnusedReferenceNumbers)
	sort.Strings(rep.BrokenInternalRefs)
	sort.Strings(rep.RawInternalTokens)
	sort.Strings(rep.BrokenClaimLinks)
	sort.Strings(rep.BrokenSourceChains)

	rep.CitationCount = len(bodyNums)
	if rep.CitationCount == 0 && len(ctx.Sources) > 0 && !hasExternalReferenceURL(markdown) {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(
			"task has %d recorded intel source(s) but report contains 0 numeric citations and no external reference URLs; for campaign intelligence reports add a compact References/Tài liệu tham khảo section with clean URLs",
			len(ctx.Sources),
		))
	}
	if len(rep.BrokenInternalRefs) > 0 ||
		len(rep.UnresolvedNumbers) > 0 ||
		len(rep.RawInternalTokens) > 0 ||
		len(rep.BrokenClaimLinks) > 0 ||
		len(rep.BrokenSourceChains) > 0 {
		rep.OK = false
	}
	return rep
}

func hasExternalReferenceURL(markdown string) bool {
	inFence := false
	for _, ln := range strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "```") {
			inFence = !inFence
			continue
		}
		if inFence || strings.HasPrefix(trim, "![") {
			continue
		}
		scan := reInlineCodeSpan.ReplaceAllString(ln, " ")
		if reURLInText.MatchString(scan) {
			return true
		}
	}
	return false
}

// VerifyCitationsPresentInExportedText verifies exported text (either report.md read
// back from a generated ZIP archive or structured text extracted from a generated DOCX)
// against renderedMarkdown by separately checking:
//  1. Body prose occurrence counts for every [N] (excluding code fences, inline code,
//     and identifier subscripts such as argv[1]) — reference rows can NEVER mask a
//     dropped body citation or a dropped duplicate citation of the same source.
//  2. Presence of the reference section and a matching row for every defined [N].
//  3. Preservation of each reference row's URL and [N] -> internal_ref mapping on the
//     same row (detecting missing entries, altered URLs, or swapped citation mappings).
func VerifyCitationsPresentInExportedText(renderedMarkdown, exportedText string, rep *CitationAuditReport) {
	if rep == nil {
		return
	}
	if rep.VerificationLimits == "" {
		rep.VerificationLimits = citationVerificationLimitsNote
	}
	expectedBody, expectedTrace, expectedHasTrace := splitReportAndTraceSection(renderedMarkdown)
	expectedBodyCounts := extractStandaloneCitationCounts(expectedBody, true)
	expectedRows := parseExpectedTraceRows(expectedTrace)

	if len(expectedBodyCounts) == 0 && len(expectedRows) == 0 {
		return
	}

	expBody, expRefSec, expHasRef := splitExportedBodyAndReferences(exportedText)
	expBodyCounts := extractStandaloneCitationCounts(expBody, true)

	missingSet := map[int]bool{}
	addMissing := func(n int) {
		if n > 0 {
			missingSet[n] = true
		}
	}
	addDiscrepancy := func(kind, ref, msg string) {
		rep.ExportDiscrepancies = append(rep.ExportDiscrepancies, msg)
		rep.Issues = append(rep.Issues, CitationIssue{
			Kind:    kind,
			Ref:     ref,
			Message: msg,
		})
		rep.OK = false
	}

	// 1. Check per-citation occurrence count in exported BODY ONLY.
	expectedNums := make([]int, 0, len(expectedBodyCounts))
	for n := range expectedBodyCounts {
		expectedNums = append(expectedNums, n)
	}
	sort.Ints(expectedNums)
	for _, n := range expectedNums {
		wantCnt := expectedBodyCounts[n]
		gotCnt := expBodyCounts[n]
		if gotCnt < wantCnt {
			addMissing(n)
			addDiscrepancy(
				"export_body_mismatch",
				fmt.Sprintf("[%d]", n),
				fmt.Sprintf("exported body citation [%d]: expected %d occurrence(s), found %d", n, wantCnt, gotCnt),
			)
		}
	}

	// 2. Check reference section rows, URLs, and [N] -> internal_ref mapping.
	if expectedHasTrace && len(expectedRows) > 0 {
		if !expHasRef {
			for _, er := range expectedRows {
				addMissing(er.Number)
			}
			addDiscrepancy("export_ref_missing", "", "exported output is missing the references/traceability section")
		} else {
			// Index exported reference lines by [N] row number (supports Markdown table rows
			// and structured DOCX table rows emitted as "| [N] | ... |").
			expRowByNum := map[int]string{}
			for _, ln := range strings.Split(strings.ReplaceAll(expRefSec, "\r\n", "\n"), "\n") {
				trim := strings.TrimSpace(ln)
				if m := reRefTableRowNumber.FindStringSubmatch(trim); len(m) == 2 {
					if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
						expRowByNum[n] = trim
					}
				}
			}
			for _, er := range expectedRows {
				refTag := fmt.Sprintf("[%d]", er.Number)
				rowText, foundRow := expRowByNum[er.Number]
				if !foundRow {
					// Fallback for non-tabular exported lines that still contain [N] inside ref section.
					for _, ln := range strings.Split(strings.ReplaceAll(expRefSec, "\r\n", "\n"), "\n") {
						if strings.Contains(ln, refTag) {
							rowText = strings.TrimSpace(ln)
							foundRow = true
							break
						}
					}
				}
				if !foundRow {
					addMissing(er.Number)
					addDiscrepancy("export_ref_missing", refTag, fmt.Sprintf("exported reference section is missing entry %s", refTag))
					continue
				}
				if er.URL != "" && !strings.Contains(rowText, er.URL) {
					addMissing(er.Number)
					addDiscrepancy("export_url_mismatch", refTag, fmt.Sprintf("exported reference %s missing or altered URL %s", refTag, er.URL))
				}
				if er.InternalRef != "" && !strings.Contains(strings.ToLower(rowText), strings.ToLower(er.InternalRef)) {
					addMissing(er.Number)
					addDiscrepancy("export_mapping_mismatch", refTag, fmt.Sprintf("exported reference %s missing or swapped trace key %s", refTag, er.InternalRef))
				}
			}
		}
	}

	if len(missingSet) > 0 {
		for _, prev := range rep.MissingInExport {
			missingSet[prev] = true
		}
		var merged []int
		for n := range missingSet {
			merged = append(merged, n)
		}
		sort.Ints(merged)
		rep.MissingInExport = merged
		rep.OK = false
	}
}
