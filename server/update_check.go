package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	settingUpdateCheck     = "update_check_enabled"
	updateCheckURL         = "https://api.github.com/repos/SonVH2511/REartex/releases/latest"
	updateTagsURL          = "https://api.github.com/repos/SonVH2511/REartex/tags?per_page=10"
	updateReleasesPageBase = "https://github.com/SonVH2511/REartex/releases"
	updateCheckInterval    = 24 * time.Hour
	updateNotesMaxRunes    = 1500
)

// UpdateInfo describes the newest upstream release or git tag fetched from GitHub.
type UpdateInfo struct {
	Tag          string `json:"latest_version,omitempty"`
	ReleaseURL   string `json:"release_url,omitempty"`
	ReleaseNotes string `json:"release_notes,omitempty"`
	PublishedAt  string `json:"published_at,omitempty"`
	Source       string `json:"source,omitempty"` // "release" | "tag"
}

// UpdateCheckStatus is returned by GET/POST /api/system/update-check.
type UpdateCheckStatus struct {
	CurrentVersion   string `json:"current_version"`
	LatestVersion    string `json:"latest_version,omitempty"`
	UpdateAvailable  bool   `json:"update_available"`
	ReleaseURL       string `json:"release_url"`
	ReleaseNotes     string `json:"release_notes,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
	Source           string `json:"source,omitempty"`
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

// updateCheck caches the last GitHub lookup in memory. A failed automatic check
// also stamps checkedAt so it is not retried for 24h; an explicit manual check
// (force=true) refreshes immediately.
type updateCheck struct {
	fetch     func(context.Context) (UpdateInfo, error)
	mu        sync.Mutex
	checkedAt time.Time
	info      UpdateInfo
	lastErr   string
}

var updates = &updateCheck{fetch: fetchLatestUpdate}

func (u *updateCheck) check(ctx context.Context, now time.Time, current string, enabled bool, force bool, envOverride string) UpdateCheckStatus {
	status := UpdateCheckStatus{
		CurrentVersion:   strings.TrimPrefix(strings.TrimSpace(current), "v"),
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
		timeout := 3 * time.Second
		if force {
			timeout = 7 * time.Second
		}
		fCtx, cancel := context.WithTimeout(ctx, timeout)
		info, err := fetchFn(fCtx)
		cancel()
		if err != nil {
			u.lastErr = err.Error()
			// Preserve previously known info on transient manual/auto errors only if force is false?
			// Reset on failure so stale versions aren't reported erroneously.
			u.info = UpdateInfo{}
		} else {
			u.info = info
			u.lastErr = ""
		}
	}

	if !u.checkedAt.IsZero() {
		status.CheckedAt = u.checkedAt.UTC().Format(time.RFC3339)
	}
	if u.info.Tag != "" {
		status.LatestVersion = u.info.Tag
		status.Source = u.info.Source
		status.PublishedAt = u.info.PublishedAt
		if u.info.ReleaseURL != "" {
			status.ReleaseURL = u.info.ReleaseURL
		} else {
			status.ReleaseURL = updateReleasesPageBase + "/tag/" + u.info.Tag
		}
		status.ReleaseNotes = u.info.ReleaseNotes
		status.UpdateAvailable = versionLess(current, u.info.Tag)
	}
	if force && u.lastErr != "" {
		status.Error = u.lastErr
	}
	return status
}

// fetchLatestUpdate queries the public GitHub API (generic User-Agent, zero cookies
// or host/user identifiers) for the latest Release and also inspects recent Tags so
// newly pushed semver tags are detected even before a GitHub Release entry is published.
func fetchLatestUpdate(ctx context.Context) (UpdateInfo, error) {
	client := &http.Client{Timeout: 6 * time.Second}

	relInfo, relErr := fetchGitHubLatestRelease(ctx, client)
	tagInfo, tagErr := fetchGitHubLatestTag(ctx, client)

	if relErr != nil && tagErr != nil {
		return UpdateInfo{}, relErr
	}
	if relErr == nil && relInfo.Tag != "" {
		// Prefer the release record (has release notes + direct asset links) unless
		// a strictly newer semver tag exists ahead of it.
		if tagErr == nil && tagInfo.Tag != "" && versionLess(relInfo.Tag, tagInfo.Tag) {
			return tagInfo, nil
		}
		return relInfo, nil
	}
	if tagErr == nil && tagInfo.Tag != "" {
		return tagInfo, nil
	}
	return UpdateInfo{}, errors.New("no valid release or tag version found")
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
		Tag:          tag,
		ReleaseURL:   relURL,
		ReleaseNotes: trimUpdateNotes(body.Body, updateNotesMaxRunes),
		PublishedAt:  strings.TrimSpace(body.PublishedAt),
		Source:       "release",
	}, nil
}

func fetchGitHubLatestTag(ctx context.Context, client *http.Client) (UpdateInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, updateTagsURL, nil)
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
		return UpdateInfo{}, errors.New("github tags: " + resp.Status)
	}
	var tags []struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tags); err != nil {
		return UpdateInfo{}, err
	}
	best := ""
	for _, t := range tags {
		name := strings.TrimSpace(t.Name)
		if _, ok := parseVersion(name); !ok {
			continue
		}
		if best == "" || versionLess(best, name) {
			best = name
		}
	}
	if best == "" {
		return UpdateInfo{}, errors.New("no semver tags found")
	}
	return UpdateInfo{
		Tag:        best,
		ReleaseURL: updateReleasesPageBase + "/tag/" + best,
		Source:     "tag",
	}, nil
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
	return strings.TrimSpace(string(r[:maxRunes])) + "…"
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
	st := updates.check(r.Context(), time.Now(), BuildVersion, enabled, false, envOv)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) runUpdateCheck(w http.ResponseWriter, r *http.Request) {
	enabled, envOv := s.updateCheckConfig()
	st := updates.check(r.Context(), time.Now(), BuildVersion, enabled, true, envOv)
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
