package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	settingUpdateCheck      = "update_check_enabled"
	updateCheckURL          = "https://api.github.com/repos/SonVH2511/REartex/releases/latest"
	updateTagsURL           = "https://api.github.com/repos/SonVH2511/REartex/tags?per_page=10"
	updateMainCommitsURL    = "https://api.github.com/repos/SonVH2511/REartex/commits?sha=main&per_page=25"
	updateGitCommitURLBase  = "https://api.github.com/repos/SonVH2511/REartex/git/commits/"
	updateReleasesPageBase  = "https://github.com/SonVH2511/REartex/releases"
	updateRepoBase          = "https://github.com/SonVH2511/REartex"
	updateCheckInterval     = 24 * time.Hour
	updateNotesMaxRunes     = 4000
	updateCommitMsgMaxRunes = 160
)

// BuildRevision optionally overrides the VCS commit revision used for source-ahead
// checks (for example via -ldflags when building from a source tarball without .git).
// When empty, currentBuildRevision() reads vcs.revision from Go's embedded build info.
var BuildRevision = ""

type mainCommitSummary struct {
	SHA     string
	Date    time.Time
	DateRaw string
	Message string
	HTMLURL string
}

type commitDateCacheEntry struct {
	date time.Time
	ok   bool
}

// UpdateInfo describes the newest upstream release, semver tag, and main commits fetched from GitHub.
type UpdateInfo struct {
	Tag              string `json:"latest_version,omitempty"`
	ReleaseURL       string `json:"release_url,omitempty"`
	ReleaseNotes     string `json:"release_notes,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
	ReleaseHasAssets bool   `json:"release_has_assets,omitempty"`
	Source           string `json:"source,omitempty"` // "release" | "tag" | "main"

	LatestTag    string `json:"latest_tag,omitempty"`
	LatestTagURL string `json:"latest_tag_url,omitempty"`
	tagCommits   map[string]string
	mainCommits  []mainCommitSummary
}

// UpdateCheckStatus is returned by GET/POST /api/system/update-check.
type UpdateCheckStatus struct {
	CurrentVersion   string `json:"current_version"`
	CurrentRevision  string `json:"current_revision,omitempty"`
	LatestVersion    string `json:"latest_version,omitempty"`
	UpdateAvailable  bool   `json:"update_available"`
	ReleaseURL       string `json:"release_url"`
	ReleaseNotes     string `json:"release_notes,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
	ReleaseHasAssets bool   `json:"release_has_assets,omitempty"`
	Source           string `json:"source,omitempty"`

	// Upstream source-channel state: newer unpacked semver tag and/or newer commits on main.
	SourceUpdateAvailable bool   `json:"source_update_available"`
	SourceLatestTag       string `json:"source_latest_tag,omitempty"`
	SourceLatestCommit    string `json:"source_latest_commit,omitempty"`
	SourceLatestMessage   string `json:"source_latest_message,omitempty"`
	SourceLatestDate      string `json:"source_latest_date,omitempty"`
	SourceCommitsAhead    int    `json:"source_commits_ahead,omitempty"`
	SourceCommitsCapped   bool   `json:"source_commits_capped,omitempty"`
	SourceURL             string `json:"source_url,omitempty"`

	CheckedAt        string `json:"checked_at,omitempty"`
	AutoCheckEnabled bool   `json:"auto_check_enabled"`
	EnvOverride      string `json:"env_override,omitempty"` // "" | "enabled" | "disabled"
	Error            string `json:"error,omitempty"`
}

// updateCheckEnvOverride inspects ARTEX_UPDATE_CHECK.
// When explicitly set to 0/false/off/no it hard-disables all outbound checks (for air-gapped labs).
// When explicitly set to 1/true/on/yes it forces auto-check enabled.
func updateCheckEnvOverride() (enabled bool, set bool) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_UPDATE_CHECK"))) {
	case "1", "true", "on", "yes":
		return true, true
	case "0", "false", "off", "no":
		return false, true
	default:
		return false, false
	}
}

// updateCheckEnabled reports whether automatic checks are enabled by environment alone.
// Kept for backwards-compatibility with callers/tests that do not have a DB handle.
func updateCheckEnabled() bool {
	if v, set := updateCheckEnvOverride(); set {
		return v
	}
	return true
}

func currentBuildRevision() string {
	if rev := strings.ToLower(strings.TrimSpace(BuildRevision)); isHexSHA(rev) {
		return rev
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			rev := strings.ToLower(strings.TrimSpace(s.Value))
			if isHexSHA(rev) {
				return rev
			}
		}
	}
	return ""
}

func isHexSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func shortSHA(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func normalizeVersionKey(v string) string {
	p, ok := parseVersion(v)
	if !ok {
		return ""
	}
	return strconv.Itoa(p[0]) + "." + strconv.Itoa(p[1]) + "." + strconv.Itoa(p[2])
}

func indexOfCommit(commits []mainCommitSummary, sha string) int {
	if sha == "" {
		return -1
	}
	target := strings.ToLower(sha)
	for i, c := range commits {
		if strings.ToLower(c.SHA) == target {
			return i
		}
	}
	return -1
}

// updateCheck caches the last GitHub lookup in memory. A failed automatic check
// also stamps checkedAt so it is not retried for 24h; an explicit manual check
// (force=true) refreshes immediately.
type updateCheck struct {
	fetch           func(context.Context) (UpdateInfo, error)
	fetchCommitDate func(context.Context, string) (time.Time, bool)
	mu              sync.Mutex
	checkedAt       time.Time
	info            UpdateInfo
	commitDates     map[string]commitDateCacheEntry
	lastErr         string
}

var updates = &updateCheck{
	fetch:           fetchLatestUpdate,
	fetchCommitDate: fetchGitHubCommitDate,
}

func (u *updateCheck) check(ctx context.Context, now time.Time, current string, enabled bool, force bool, envOverride string) UpdateCheckStatus {
	return u.checkWithRevision(ctx, now, current, "", enabled, force, envOverride)
}

func (u *updateCheck) checkWithRevision(ctx context.Context, now time.Time, current string, currentRev string, enabled bool, force bool, envOverride string) UpdateCheckStatus {
	rev := strings.ToLower(strings.TrimSpace(currentRev))
	if !isHexSHA(rev) {
		rev = ""
	}
	status := UpdateCheckStatus{
		CurrentVersion:   strings.TrimPrefix(strings.TrimSpace(current), "v"),
		CurrentRevision:  rev,
		ReleaseURL:       updateReleasesPageBase,
		AutoCheckEnabled: enabled,
		EnvOverride:      envOverride,
	}
	if envOverride == "disabled" {
		if force {
			status.Error = "Update checks are disabled by ARTEX_UPDATE_CHECK=0."
		}
		return status
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	shouldFetch := force || (enabled && (u.checkedAt.IsZero() || now.Sub(u.checkedAt) >= updateCheckInterval))
	if shouldFetch {
		u.checkedAt = now
		fetchFn := u.fetch
		if fetchFn == nil {
			fetchFn = fetchLatestUpdate
		}
		timeout := 4 * time.Second
		if force {
			timeout = 8 * time.Second
		}
		fCtx, cancel := context.WithTimeout(ctx, timeout)
		info, err := fetchFn(fCtx)
		if err != nil {
			cancel()
			u.lastErr = err.Error()
			// Reset on failure so stale versions aren't reported erroneously.
			u.info = UpdateInfo{}
			u.commitDates = nil
		} else {
			u.info = info
			u.lastErr = ""
			u.commitDates = nil
			// If the relevant base commit is outside the 25-commit main window, run a
			// single ~500B commit lookup to distinguish older public commits from
			// private/unpushed local branches without ever triggering false positives.
			if u.fetchCommitDate != nil && len(info.mainCommits) > 0 {
				isRel := info.Source == "" || info.Source == "release"
				relAvail := info.Tag != "" && isRel && versionLess(current, info.Tag)
				baseSHA := resolveSourceBaseSHA(info, current, rev, relAvail)
				if baseSHA != "" && indexOfCommit(info.mainCommits, baseSHA) < 0 {
					dt, ok := u.fetchCommitDate(fCtx, baseSHA)
					u.commitDates = map[string]commitDateCacheEntry{
						baseSHA: {date: dt, ok: ok},
					}
				}
			}
			cancel()
		}
	}

	if !u.checkedAt.IsZero() {
		status.CheckedAt = u.checkedAt.UTC().Format(time.RFC3339)
	}
	applyUpdateInfo(&status, u.info, u.commitDates, current, rev)
	if force && u.lastErr != "" {
		status.Error = u.lastErr
	}
	return status
}

func resolveSourceBaseSHA(info UpdateInfo, current string, currentRev string, releaseUpdateAvailable bool) string {
	if releaseUpdateAvailable {
		if k := normalizeVersionKey(info.Tag); k != "" && info.tagCommits != nil {
			if sha := strings.ToLower(strings.TrimSpace(info.tagCommits[k])); isHexSHA(sha) {
				return sha
			}
		}
		return ""
	}
	if isHexSHA(currentRev) {
		return strings.ToLower(currentRev)
	}
	if k := normalizeVersionKey(current); k != "" && info.tagCommits != nil {
		if sha := strings.ToLower(strings.TrimSpace(info.tagCommits[k])); isHexSHA(sha) {
			return sha
		}
	}
	return ""
}

func applyUpdateInfo(status *UpdateCheckStatus, info UpdateInfo, commitDates map[string]commitDateCacheEntry, current string, currentRev string) {
	isRelease := info.Source == "" || info.Source == "release"
	if info.Tag != "" {
		status.LatestVersion = info.Tag
		status.Source = info.Source
		status.PublishedAt = info.PublishedAt
		status.ReleaseHasAssets = info.ReleaseHasAssets
		if info.ReleaseURL != "" {
			status.ReleaseURL = info.ReleaseURL
		} else {
			status.ReleaseURL = updateReleasesPageBase + "/tag/" + info.Tag
		}
		status.ReleaseNotes = info.ReleaseNotes
		if isRelease {
			status.UpdateAvailable = versionLess(current, info.Tag)
		}
	} else if info.Source != "" {
		status.Source = info.Source
	}

	// 1. Check whether a newer semver git tag exists ahead of both current version
	// and the latest packaged Release (e.g. tag pushed before a GitHub Release).
	newerTag := ""
	newerTagURL := ""
	candidateTag := info.LatestTag
	candidateTagURL := info.LatestTagURL
	if candidateTag == "" && info.Source == "tag" {
		candidateTag = info.Tag
		candidateTagURL = info.ReleaseURL
	}
	if candidateTag != "" && versionLess(current, candidateTag) {
		if !isRelease || info.Tag == "" || versionLess(info.Tag, candidateTag) {
			newerTag = candidateTag
			if candidateTagURL != "" {
				newerTagURL = candidateTagURL
			} else {
				newerTagURL = updateReleasesPageBase + "/tag/" + candidateTag
			}
		}
	}

	// 2. Check whether main has commits ahead of the installed commit (or ahead of
	// the latest packaged Release when a packaged Release update is already available).
	ahead := 0
	capped := false
	baseSHA := resolveSourceBaseSHA(info, current, currentRev, status.UpdateAvailable)
	if len(info.mainCommits) > 0 && baseSHA != "" {
		if idx := indexOfCommit(info.mainCommits, baseSHA); idx > 0 {
			ahead = idx
		} else if idx < 0 && commitDates != nil {
			if entry, checked := commitDates[baseSHA]; checked && entry.ok {
				oldest := info.mainCommits[len(info.mainCommits)-1].Date
				if !oldest.IsZero() && !entry.date.IsZero() && entry.date.Before(oldest) {
					ahead = len(info.mainCommits)
					capped = true
				}
			}
		}
	}

	if newerTag != "" || ahead > 0 {
		status.SourceUpdateAvailable = true
		status.SourceLatestTag = newerTag
		status.SourceCommitsAhead = ahead
		status.SourceCommitsCapped = capped
		if len(info.mainCommits) > 0 {
			head := info.mainCommits[0]
			status.SourceLatestCommit = head.SHA
			status.SourceLatestMessage = head.Message
			status.SourceLatestDate = head.DateRaw
		}
		switch {
		case ahead > 0 && baseSHA != "":
			status.SourceURL = updateRepoBase + "/compare/" + shortSHA(baseSHA) + "...main"
		case newerTagURL != "":
			status.SourceURL = newerTagURL
		default:
			status.SourceURL = updateRepoBase + "/commits/main"
		}
	}
}

// fetchLatestUpdate queries the public GitHub API (generic User-Agent, zero cookies
// or host/user identifiers) in parallel for:
//  1. the latest packaged Release,
//  2. recent semver tags (and their commit SHAs), and
//  3. the latest 25 commits on main (metadata only, no file diffs).
func fetchLatestUpdate(ctx context.Context) (UpdateInfo, error) {
	client := &http.Client{Timeout: 6 * time.Second}

	var (
		wg          sync.WaitGroup
		relInfo     UpdateInfo
		relErr      error
		latestTag   string
		tagCommits  map[string]string
		tagErr      error
		mainCommits []mainCommitSummary
		mainErr     error
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		relInfo, relErr = fetchGitHubLatestRelease(ctx, client)
	}()
	go func() {
		defer wg.Done()
		latestTag, tagCommits, tagErr = fetchGitHubTags(ctx, client)
	}()
	go func() {
		defer wg.Done()
		mainCommits, mainErr = fetchGitHubMainCommits(ctx, client)
	}()
	wg.Wait()

	if relErr != nil && tagErr != nil && mainErr != nil {
		return UpdateInfo{}, relErr
	}

	info := UpdateInfo{
		tagCommits:  tagCommits,
		mainCommits: mainCommits,
	}
	if relErr == nil && relInfo.Tag != "" {
		info.Tag = relInfo.Tag
		info.ReleaseURL = relInfo.ReleaseURL
		info.ReleaseNotes = relInfo.ReleaseNotes
		info.PublishedAt = relInfo.PublishedAt
		info.ReleaseHasAssets = relInfo.ReleaseHasAssets
		info.Source = "release"
	}
	if tagErr == nil && latestTag != "" {
		info.LatestTag = latestTag
		info.LatestTagURL = updateReleasesPageBase + "/tag/" + latestTag
		if info.Tag == "" {
			info.Tag = latestTag
			info.ReleaseURL = info.LatestTagURL
			info.Source = "tag"
		}
	}
	if info.Tag == "" && len(mainCommits) > 0 {
		info.Source = "main"
	}
	if info.Tag == "" && info.LatestTag == "" && len(mainCommits) == 0 {
		return UpdateInfo{}, errors.New("no valid release, tag, or commit version found")
	}
	return info, nil
}

func fetchGitHubLatestRelease(ctx context.Context, client *http.Client) (UpdateInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, updateCheckURL, nil)
	if err != nil {
		return UpdateInfo{}, err
	}
	req.Header.Set("User-Agent", "reartex-update-check")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return UpdateInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return UpdateInfo{}, errors.New("github releases: " + resp.Status)
	}
	var body struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		Body        string `json:"body"`
		PublishedAt string `json:"published_at"`
		Assets      []struct {
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return UpdateInfo{}, err
	}
	tag := strings.TrimSpace(body.TagName)
	if _, ok := parseVersion(tag); !ok {
		return UpdateInfo{}, errors.New("invalid release tag")
	}
	relURL := strings.TrimSpace(body.HTMLURL)
	if relURL == "" {
		relURL = updateReleasesPageBase + "/tag/" + tag
	}
	return UpdateInfo{
		Tag:              tag,
		ReleaseURL:       relURL,
		ReleaseNotes:     trimUpdateNotes(body.Body, updateNotesMaxRunes),
		PublishedAt:      strings.TrimSpace(body.PublishedAt),
		ReleaseHasAssets: len(body.Assets) > 0,
		Source:           "release",
	}, nil
}

func fetchGitHubTags(ctx context.Context, client *http.Client) (string, map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, updateTagsURL, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", "reartex-update-check")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, errors.New("github tags: " + resp.Status)
	}
	var tags []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tags); err != nil {
		return "", nil, err
	}
	best := ""
	commits := make(map[string]string, len(tags))
	for _, t := range tags {
		name := strings.TrimSpace(t.Name)
		key := normalizeVersionKey(name)
		if key == "" {
			continue
		}
		if sha := strings.ToLower(strings.TrimSpace(t.Commit.SHA)); isHexSHA(sha) {
			if _, exists := commits[key]; !exists {
				commits[key] = sha
			}
		}
		if best == "" || versionLess(best, name) {
			best = name
		}
	}
	if best == "" {
		return "", nil, errors.New("no semver tags found")
	}
	return best, commits, nil
}

func fetchGitHubMainCommits(ctx context.Context, client *http.Client) ([]mainCommitSummary, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, updateMainCommitsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "reartex-update-check")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("github commits: " + resp.Status)
	}
	var raw []struct {
		SHA     string `json:"sha"`
		HTMLURL string `json:"html_url"`
		Commit  struct {
			Message   string `json:"message"`
			Committer struct {
				Date string `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]mainCommitSummary, 0, len(raw))
	for _, c := range raw {
		sha := strings.ToLower(strings.TrimSpace(c.SHA))
		if !isHexSHA(sha) {
			continue
		}
		dateRaw := strings.TrimSpace(c.Commit.Committer.Date)
		dt, _ := time.Parse(time.RFC3339, dateRaw)
		subject := strings.TrimSpace(strings.SplitN(strings.ReplaceAll(c.Commit.Message, "\r\n", "\n"), "\n", 2)[0])
		out = append(out, mainCommitSummary{
			SHA:     sha,
			Date:    dt,
			DateRaw: dateRaw,
			Message: trimUpdateNotes(subject, updateCommitMsgMaxRunes),
			HTMLURL: strings.TrimSpace(c.HTMLURL),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("no commits found on main")
	}
	return out, nil
}

// fetchGitHubCommitDate performs a ~500B commit lookup to verify whether sha exists
// on the public repository and return its committer timestamp.
func fetchGitHubCommitDate(ctx context.Context, sha string) (time.Time, bool) {
	if !isHexSHA(sha) {
		return time.Time{}, false
	}
	client := &http.Client{Timeout: 4 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, updateGitCommitURLBase+strings.ToLower(sha), nil)
	if err != nil {
		return time.Time{}, false
	}
	req.Header.Set("User-Agent", "reartex-update-check")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return time.Time{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, false
	}
	var body struct {
		Committer struct {
			Date string `json:"date"`
		} `json:"committer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return time.Time{}, false
	}
	dt, err := time.Parse(time.RFC3339, strings.TrimSpace(body.Committer.Date))
	if err != nil {
		return time.Time{}, false
	}
	return dt, true
}

func trimUpdateNotes(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if s == "" || maxRunes <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	cut := string(r[:maxRunes])
	// Prefer cutting on a newline near the limit so Markdown tokens aren't split mid-line.
	if nl := strings.LastIndex(cut, "\n"); nl > len(cut)*3/4 {
		cut = cut[:nl]
	}
	return strings.TrimSpace(cut) + "…"
}

func (s *Server) updateCheckConfig() (enabled bool, envOverride string) {
	if v, set := updateCheckEnvOverride(); set {
		if v {
			return true, "enabled"
		}
		return false, "disabled"
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg.GetBool(settingUpdateCheck, true), ""
	}
	return true, ""
}

func (s *Server) getUpdateCheck(w http.ResponseWriter, r *http.Request) {
	enabled, envOv := s.updateCheckConfig()
	st := updates.checkWithRevision(r.Context(), time.Now(), BuildVersion, currentBuildRevision(), enabled, false, envOv)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) runUpdateCheck(w http.ResponseWriter, r *http.Request) {
	enabled, envOv := s.updateCheckConfig()
	st := updates.checkWithRevision(r.Context(), time.Now(), BuildVersion, currentBuildRevision(), enabled, true, envOv)
	writeJSON(w, http.StatusOK, st)
}

// versionLess reports whether a < b, comparing the leading numeric
// major.minor.patch of each ("v2.2.0-3-gabc" reads as 2.2.0). A version
// without a leading number (for example "dev") never compares as older.
func versionLess(a, b string) bool {
	pa, oka := parseVersion(a)
	pb, okb := parseVersion(b)
	if !oka || !okb {
		return false
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

func parseVersion(s string) ([3]int, bool) {
	var out [3]int
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
