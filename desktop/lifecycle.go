package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type CloseBehavior string

const (
	CloseHideToTray    CloseBehavior = "hide_to_tray"
	CloseAskBeforeExit CloseBehavior = "ask_before_exit"
)

type ExitScope string

const (
	// ExitScopeApp means exiting will also stop the local REartex backend started
	// by this desktop instance (affecting any open web sessions on the same port).
	ExitScopeApp ExitScope = "app"
	// ExitScopeDesktop means exiting only closes the desktop window while an
	// independent or kept-alive local REartex service continues running.
	ExitScopeDesktop ExitScope = "desktop"
)

type CloseAction string

const (
	ActionExitDirect      CloseAction = "exit_direct"
	ActionHideToTray      CloseAction = "hide_to_tray"
	ActionMinimizeTaskbar CloseAction = "minimize_taskbar"
	ActionConfirmExit     CloseAction = "confirm_exit"
)

type SavedRoute struct {
	User      string `json:"user"`
	Path      string `json:"path"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type DesktopPreferences struct {
	CloseBehavior CloseBehavior `json:"close_behavior"`
	LastRoute     *SavedRoute   `json:"last_route,omitempty"`
}

func defaultDesktopPreferences() DesktopPreferences {
	return DesktopPreferences{
		CloseBehavior: CloseHideToTray,
	}
}

func normalizeCloseBehavior(raw string) CloseBehavior {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case string(CloseAskBeforeExit):
		return CloseAskBeforeExit
	default:
		return CloseHideToTray
	}
}

// SanitizeSavedRoutePath ensures a persisted in-app route is strictly a safe
// relative path inside the console (never external, protocol-relative, or auth).
func SanitizeSavedRoutePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || len(p) > 2048 {
		return ""
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return ""
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	lower := strings.ToLower(p)
	if strings.HasPrefix(lower, "/login") || strings.HasPrefix(lower, "/setup") || strings.HasPrefix(lower, "/poc-render") {
		return ""
	}
	return p
}

func desktopPrefsPath(rootDir string) string {
	return filepath.Join(rootDir, "data", "desktop-preferences.json")
}

func loadDesktopPreferences(rootDir string) DesktopPreferences {
	prefs := defaultDesktopPreferences()
	b, err := os.ReadFile(desktopPrefsPath(rootDir))
	if err != nil {
		return prefs
	}
	var disk DesktopPreferences
	if err := json.Unmarshal(b, &disk); err != nil {
		return prefs
	}
	prefs.CloseBehavior = normalizeCloseBehavior(string(disk.CloseBehavior))
	if disk.LastRoute != nil {
		user := strings.TrimSpace(disk.LastRoute.User)
		path := SanitizeSavedRoutePath(disk.LastRoute.Path)
		if user != "" && path != "" {
			prefs.LastRoute = &SavedRoute{
				User:      user,
				Path:      path,
				UpdatedAt: disk.LastRoute.UpdatedAt,
			}
		}
	}
	return prefs
}

func saveDesktopPreferences(rootDir string, prefs DesktopPreferences) error {
	prefs.CloseBehavior = normalizeCloseBehavior(string(prefs.CloseBehavior))
	if prefs.LastRoute != nil {
		user := strings.TrimSpace(prefs.LastRoute.User)
		path := SanitizeSavedRoutePath(prefs.LastRoute.Path)
		if user == "" || path == "" {
			prefs.LastRoute = nil
		} else {
			if prefs.LastRoute.UpdatedAt == "" {
				prefs.LastRoute.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			}
			prefs.LastRoute = &SavedRoute{
				User:      user,
				Path:      path,
				UpdatedAt: prefs.LastRoute.UpdatedAt,
			}
		}
	}
	target := desktopPrefsPath(rootDir)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(prefs, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		// On Windows, Rename fails if target exists in some Go/FS setups; fall back cleanly.
		_ = os.Remove(target)
		if err2 := os.Rename(tmp, target); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

// DecideCloseAction computes what X / Alt+F4 must do without ever hiding the
// window when there is no tray icon available to restore it.
func DecideCloseAction(appLoaded bool, behavior CloseBehavior, trayAvailable bool) CloseAction {
	if !appLoaded {
		// On the startup splash or error screen, closing always exits cleanly.
		return ActionExitDirect
	}
	if normalizeCloseBehavior(string(behavior)) == CloseAskBeforeExit {
		return ActionConfirmExit
	}
	if trayAvailable {
		return ActionHideToTray
	}
	// Tray is unavailable or disappeared: never strand a hidden window.
	return ActionMinimizeTaskbar
}

// ShouldConfirmExit determines whether an explicit exit request must present
// the single confirmation dialog before shutting down.
func ShouldConfirmExit(source string, scope ExitScope, behavior CloseBehavior, hasUnsavedChanges bool) bool {
	if hasUnsavedChanges {
		return true
	}
	if scope == ExitScopeApp {
		return true
	}
	if source == "window_close" && normalizeCloseBehavior(string(behavior)) == CloseAskBeforeExit {
		return true
	}
	return false
}

// ExitActionLabel matches the exact scope of the exit operation so the user is
// never misled about whether open web sessions will be affected.
func ExitActionLabel(scope ExitScope) string {
	if scope == ExitScopeDesktop {
		return "Exit desktop"
	}
	return "Exit REartex"
}

// TrayExitMenuLabel returns the Win32 menu caption with accelerator matching scope.
func TrayExitMenuLabel(scope ExitScope) string {
	if scope == ExitScopeDesktop {
		return "E&xit desktop"
	}
	return "E&xit REartex"
}

// ParseServerModeArgs routes single-binary invocations between desktop GUI mode
// (default when launched with no server flags) and headless server mode.
func ParseServerModeArgs(args []string) (isServer bool, serverArgs []string) {
	if len(args) == 0 {
		return false, nil
	}
	serverFlags := map[string]bool{
		"--server":           true,
		"-server":            true,
		"--headless":         true,
		"-headless":          true,
		"-addr":              true,
		"--addr":             true,
		"-data":              true,
		"--data":             true,
		"-proxy":             true,
		"--proxy":            true,
		"-exec-uid":          true,
		"--exec-uid":         true,
		"-exec-gid":          true,
		"--exec-gid":         true,
		"-dev-no-isolation":  true,
		"--dev-no-isolation": true,
		"-version":           true,
		"--version":          true,
		"-h":                 true,
		"-help":              true,
		"--help":             true,
	}
	modeOnly := map[string]bool{
		"--server":   true,
		"-server":    true,
		"--headless": true,
		"-headless":  true,
	}

	out := make([]string, 0, len(args))
	for _, a := range args {
		flagName := a
		if idx := strings.IndexByte(a, '='); idx >= 0 {
			flagName = a[:idx]
		}
		if serverFlags[flagName] {
			isServer = true
		}
		if modeOnly[a] {
			continue
		}
		out = append(out, a)
	}
	if !isServer {
		return false, nil
	}
	return true, out
}

// ResolveAppRootDir locates the REartex workspace root containing config.json /
// data / skills next to the single executable (falling back to parent in dev).
func ResolveAppRootDir(exePath string, stat func(string) (os.FileInfo, error)) string {
	if stat == nil {
		stat = os.Stat
	}
	hasWorkspaceMarker := func(dir string) bool {
		for _, name := range []string{"config.json", "data", "skills"} {
			if _, err := stat(filepath.Join(dir, name)); err == nil {
				return true
			}
		}
		return false
	}
	if exePath != "" {
		dir := filepath.Dir(exePath)
		if hasWorkspaceMarker(dir) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent != dir && hasWorkspaceMarker(parent) {
			return parent
		}
		return dir
	}
	wd, err := os.Getwd()
	if err == nil && wd != "" {
		return wd
	}
	return "."
}

// BuildSplashTransitionScript returns the JS statement used to leave the
// startup splash document by replacing its history entry in place rather than
// pushing startURL on top of the splash screen.
func BuildSplashTransitionScript(targetURL string) string {
	b, _ := json.Marshal(targetURL)
	return "window.location.replace(" + string(b) + ");"
}

// SplashRecoveryURL returns targetURL only when the desktop app has already
// transitioned out of startup, so any accidental Back navigation onto the
// splash document immediately recovers instead of spinning forever.
func SplashRecoveryURL(appLoaded bool, targetURL string) string {
	if !appLoaded {
		return ""
	}
	return targetURL
}

// SanitizeExternalBrowserURL validates an external URL before passing it to
// Windows ShellExecuteW("open", ...). Only absolute http/https URLs with a
// non-empty host and no control characters are permitted, preventing local
// file, protocol-handler, or UNC path execution from untrusted web content.
func SanitizeExternalBrowserURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 4096 {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return u.String()
}

var errDesktopExitCancelled = errors.New("exit cancelled by user")
