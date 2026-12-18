package re

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/png"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var pocNonSlugRE = regexp.MustCompile(`[^a-z0-9_-]+`)
var crtLibRE = regexp.MustCompile(`(?i)^(?:msvcrt|msvcp\d*|msvcr\d*|ucrtbase|vcruntime\d*|concrt\d*|api-ms-win-crt-|libc\.so|libm\.so|libstdc\+\+|libgcc_s|libpthread)`)
var stdcallSuffixRE = regexp.MustCompile(`@\d+$`)
var impPrefixRE = regexp.MustCompile(`^(?:j_)?(?:__imp_|_imp_|imp_)+`)

// MaxPoCCaptureLines bounds a single contiguous PoC code capture to prevent sprawling
// multi-method dumps that overflow Word pages, while still accommodating a single focused
// function or manifest section when every line is needed to prove the claim.
const MaxPoCCaptureLines = 90

// EvaluatePoCLayout estimates how tall a captured PoC PNG will render at full Word report
// width (6.4") and returns a non-blocking layout hint if the image is unusually tall.
func EvaluatePoCLayout(widthPx, heightPx, lineCount int) (float64, string) {
	if widthPx <= 0 || heightPx <= 0 {
		return 0, ""
	}
	estWordH := 6.4 * (float64(heightPx) / float64(widthPx))
	if estWordH > 5.4 || lineCount > 55 {
		return estWordH, fmt.Sprintf(
			"Tall PoC framing (%dx%d px, %d lines, ~%.1f\" tall at full Word width). Verify every captured line directly supports the claim — split unrelated or multiple methods into separate focused PoCs so Word layout stays balanced and code stays readable.",
			widthPx, heightPx, lineCount, estWordH,
		)
	}
	return estWordH, ""
}

// ErrPoCRendererUnavailable signals that no headless Playwright/Chromium runtime is available
// on this host so interactive UI clients may fall back to the same-palette local canvas renderer.
var ErrPoCRendererUnavailable = errors.New("headless PoC PNG renderer unavailable")

var (
	pocRenderBaseMu  sync.RWMutex
	pocRenderBaseURL string
)

// SetPoCRenderBaseURL records the server's local loopback base URL (e.g. "http://127.0.0.1:8787")
// once the HTTP listener address is known, allowing both HTTP handlers and internal agent tools
// (`re_capture_poc`) to render through the exact embedded `/poc-render` UI component.
func SetPoCRenderBaseURL(baseURL string) {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	pocRenderBaseMu.Lock()
	pocRenderBaseURL = u
	pocRenderBaseMu.Unlock()
}

// GetPoCRenderBaseURL returns the registered loopback base URL for `/poc-render`.
func GetPoCRenderBaseURL() string {
	pocRenderBaseMu.RLock()
	defer pocRenderBaseMu.RUnlock()
	return pocRenderBaseURL
}

// LoopbackBaseURLFromAddr converts a Go listen address (":8787", "0.0.0.0:8787", "[::]:8787",
// "127.0.0.1:54321") into a strictly loopback HTTP base URL suitable for local Playwright capture.
func LoopbackBaseURLFromAddr(addr string) string {
	raw := strings.TrimSpace(addr)
	if raw == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || strings.TrimSpace(port) == "" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "", "0.0.0.0", "::", "localhost", "127.0.0.1":
		return "http://127.0.0.1:" + port
	case "::1":
		return "http://[::1]:" + port
	default:
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			if ip.To4() == nil {
				return "http://[" + host + "]:" + port
			}
			return "http://" + host + ":" + port
		}
		return "http://127.0.0.1:" + port
	}
}

// PoCCallout marks a single line inside a captured PoC with a subtle inline arrow note
// (e.g. "← creates scheduled task") so readers immediately spot the proving operation.
type PoCCallout struct {
	Line  int    `json:"line"`
	Label string `json:"label"`
	Tone  string `json:"tone,omitempty"` // amber (default) | red | green | blue
}

// PoCCapturePayload mirrors the JSON contract accepted by `window.__renderPoC` on `/poc-render`.
type PoCCapturePayload struct {
	SnippetLanguage    string            `json:"snippet_language,omitempty"`
	WorldMap           *ReportMap        `json:"world_map,omitempty"`
	Code               string            `json:"code"`
	Language           string            `json:"language"`
	SymbolName         string            `json:"symbol_name,omitempty"`
	StartLine          int               `json:"start_line"`
	EndLine            int               `json:"end_line"`
	Theme              string            `json:"theme"`
	IncludeStickyScope bool              `json:"include_sticky_scope"`
	StripOverlayMeta   bool              `json:"strip_overlay_meta"`
	ShowHeader         bool              `json:"show_header"`
	Header             string            `json:"header,omitempty"`
	WidthPx            int               `json:"width_px,omitempty"`
	AutoWidth          bool              `json:"auto_width,omitempty"`
	HighlightLines     []int             `json:"highlight_lines,omitempty"`
	Callouts           []PoCCallout      `json:"callouts,omitempty"`
	SymbolKinds        map[string]string `json:"symbol_kinds,omitempty"`
}

// NormalizePoCAnnotations filters highlight lines and inline callouts strictly to
// [startLine, endLine], deduplicates lines, trims labels (max 96 runes), and normalizes tone.
func NormalizePoCAnnotations(highlight []int, callouts []PoCCallout, startLine, endLine int) ([]int, []PoCCallout) {
	var normLines []int
	if len(highlight) > 0 {
		seen := make(map[int]bool, len(highlight))
		for _, ln := range highlight {
			if ln < startLine || ln > endLine || seen[ln] {
				continue
			}
			seen[ln] = true
			normLines = append(normLines, ln)
		}
		sort.Ints(normLines)
	}
	var normCallouts []PoCCallout
	if len(callouts) > 0 {
		seenLine := make(map[int]bool, len(callouts))
		for _, c := range callouts {
			if c.Line < startLine || c.Line > endLine || seenLine[c.Line] {
				continue
			}
			lbl := strings.Join(strings.Fields(strings.TrimSpace(c.Label)), " ")
			if lbl == "" {
				continue
			}
			rs := []rune(lbl)
			if len(rs) > 96 {
				lbl = string(rs[:95]) + "…"
			}
			tone := strings.ToLower(strings.TrimSpace(c.Tone))
			switch tone {
			case "red", "green", "blue", "amber":
			default:
				tone = "amber"
			}
			seenLine[c.Line] = true
			normCallouts = append(normCallouts, PoCCallout{Line: c.Line, Label: lbl, Tone: tone})
		}
		sort.Slice(normCallouts, func(i, j int) bool { return normCallouts[i].Line < normCallouts[j].Line })
	}
	return normLines, normCallouts
}

// ValidatePoCLineRange enforces a strictly valid, contiguous 1-based line range within `totalLines`.
func ValidatePoCLineRange(totalLines, startLine, endLine int) (int, int, error) {
	if totalLines <= 0 {
		return 0, 0, errors.New("symbol has no code lines to capture")
	}
	if startLine <= 0 {
		startLine = 1
	}
	if endLine <= 0 {
		endLine = startLine + 44
		if endLine > totalLines {
			endLine = totalLines
		}
	}
	if startLine > totalLines {
		return 0, 0, fmt.Errorf("start_line (%d) exceeds total lines (%d)", startLine, totalLines)
	}
	if endLine < startLine {
		return 0, 0, fmt.Errorf("end_line (%d) must be >= start_line (%d)", endLine, startLine)
	}
	if endLine > totalLines {
		endLine = totalLines
	}
	if endLine-startLine+1 > MaxPoCCaptureLines {
		return 0, 0, fmt.Errorf("line range %d..%d (%d lines) exceeds maximum %d lines per PoC",
			startLine, endLine, endLine-startLine+1, MaxPoCCaptureLines)
	}
	return startLine, endLine, nil
}

// CountCodeLines returns the line count after normalizing CRLF -> LF.
func CountCodeLines(code string) int {
	norm := strings.ReplaceAll(code, "\r\n", "\n")
	if strings.TrimSpace(norm) == "" {
		return 0
	}
	return strings.Count(norm, "\n") + 1
}

// BuildSymbolKindsMap maps symbol display/raw names (lowercase) to the 4 disassembler categories
// consumed by `RECodeViewer` / `<REPoCFrame>` ("entry" | "user" | "native_lib" | "dynamic_api").
func BuildSymbolKindsMap(syms []Symbol) map[string]string {
	return BuildSymbolKindsMapWithImports(syms, nil)
}

// BuildSymbolKindsMapWithImports enriches `BuildSymbolKindsMap` with the binary's full IAT/PLT
// import table (`art.Metadata.Imports`) so every real Win32 / ELF / Mach-O OS API renders pink
// (`dynamic_api`) even when symbol lists are truncated, while CRT runtime DLLs stay `native_lib`.
func BuildSymbolKindsMapWithImports(syms []Symbol, imports []ImportEntry) map[string]string {
	if len(syms) == 0 && len(imports) == 0 {
		return nil
	}
	out := make(map[string]string, len(syms)*2+len(imports)*2)
	setKey := func(k, kind string) {
		k = strings.TrimSpace(strings.ToLower(k))
		if len(k) < 2 {
			return
		}
		if cur, exists := out[k]; !exists || kind == "entry" || (kind == "dynamic_api" && cur != "entry") {
			out[k] = kind
		}
	}
	registerName := func(raw, kind string) {
		c := strings.TrimSpace(strings.ToLower(raw))
		if c == "" {
			return
		}
		setKey(c, kind)
		s := c
		if bang := strings.LastIndexByte(s, '!'); bang >= 0 && bang+1 < len(s) {
			s = s[bang+1:]
			setKey(s, kind)
		}
		for _, seg := range []string{"cs:", "ds:", "es:", "fs:", "gs:", "ss:"} {
			s = strings.TrimPrefix(s, seg)
		}
		s = impPrefixRE.ReplaceAllString(s, "")
		s = strings.TrimSuffix(s, "@plt")
		setKey(s, kind)
		noStd := stdcallSuffixRE.ReplaceAllString(s, "")
		if noStd != s {
			setKey(noStd, kind)
		}
		if idx := strings.LastIndexAny(s, ".:"); idx >= 0 && idx+1 < len(s) {
			setKey(s[idx+1:], kind)
		}
		if parts := strings.Split(s, "."); len(parts) >= 2 {
			out[parts[len(parts)-2]+"."+parts[len(parts)-1]] = kind
		}
	}
	for _, imp := range imports {
		if strings.TrimSpace(imp.Name) == "" {
			continue
		}
		libBase := strings.TrimSpace(imp.Library)
		if slash := strings.LastIndexAny(libBase, `/\`); slash >= 0 {
			libBase = libBase[slash+1:]
		}
		kind := "dynamic_api"
		if libBase != "" && crtLibRE.MatchString(libBase) {
			kind = "native_lib"
		}
		registerName(imp.Name, kind)
		if libBase != "" {
			registerName(libBase+"!"+imp.Name, kind)
		}
	}
	for _, s := range syms {
		kind := classifyDisasmCodeKind(s)
		if kind == "" {
			continue
		}
		for _, candidate := range []string{s.Name, s.RenamedTo, s.DemangledName} {
			if strings.TrimSpace(candidate) != "" {
				registerName(candidate, kind)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func classifyDisasmCodeKind(s Symbol) string {
	switch strings.ToLower(strings.TrimSpace(s.Kind)) {
	case "import", "plt", "thunk":
		return "dynamic_api"
	case "export", "entrypoint", "entry":
		return "entry"
	case "string", "data", "resource":
		return ""
	}
	low := strings.ToLower(strings.TrimSpace(s.Name))
	if s.RenamedTo != "" {
		low = strings.ToLower(strings.TrimSpace(s.RenamedTo))
	}
	short := low
	if idx := strings.LastIndexAny(low, ".:"); idx >= 0 && idx+1 < len(low) {
		short = low[idx+1:]
	}
	switch short {
	case "main", "_main", "wmain", "winmain", "wwinmain", "dllmain", "_start", "start",
		"entry", "jni_onload", "attachbasecontext", "oncreate", "onstartcommand", "onreceive", "onbind":
		return "entry"
	}
	if strings.EqualFold(s.OriginClass, "dynamic_api") {
		return "dynamic_api"
	}
	if strings.EqualFold(s.OriginClass, "native_lib") || strings.TrimSpace(s.LibraryOwner) != "" {
		return "native_lib"
	}
	if strings.HasPrefix(low, "__imp_") || strings.HasPrefix(low, "imp_") || strings.HasSuffix(low, "@plt") {
		return "dynamic_api"
	}
	return "user"
}

// SanitizePoCSlug turns an arbitrary PoC title into a safe lowercase filename segment.
func SanitizePoCSlug(title string) string {
	clean := strings.Trim(pocNonSlugRE.ReplaceAllString(strings.ToLower(strings.TrimSpace(title)), "_"), "_")
	if len(clean) > 36 {
		clean = clean[:36]
	}
	if clean == "" {
		return "evidence"
	}
	return clean
}

// WritePoCPNGFile atomically writes `imgBytes` into `pocDir` (reusing `existingFilename` when
// non-empty so saved report Markdown references stay intact, or generating a new timestamped name).
func WritePoCPNGFile(pocDir, existingFilename, title string, imgBytes []byte) (string, error) {
	if strings.TrimSpace(pocDir) == "" {
		return "", errors.New("pocDir is required")
	}
	if len(imgBytes) == 0 {
		return "", errors.New("empty PNG payload")
	}
	if err := os.MkdirAll(pocDir, 0o755); err != nil {
		return "", err
	}
	fname := strings.TrimSpace(existingFilename)
	if fname != "" {
		base := filepath.Base(fname)
		if base == "." || base == ".." || base != fname || strings.ContainsAny(base, `/\`) {
			return "", errors.New("invalid existing PoC filename")
		}
		fname = base
	} else {
		fname = fmt.Sprintf("poc_%d_%s.png", time.Now().UnixMilli(), SanitizePoCSlug(title))
	}
	dst := filepath.Join(pocDir, fname)
	tmp, err := os.CreateTemp(pocDir, ".poc-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(imgBytes); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", err
	}
	cleanup = false
	return fname, nil
}

// RenderPoCToPNG captures a 2x-DPI authentic PNG screenshot of `payload` by driving the running
// REartex server's `/poc-render` route (`<REPoCFrame>`) via `scripts/render_poc_png.py`.
func RenderPoCToPNG(ctx context.Context, payload PoCCapturePayload, renderBaseURL string, scriptDir string) ([]byte, int, int, error) {
	if strings.TrimSpace(payload.Code) == "" {
		return nil, 0, 0, errors.New("empty code content")
	}
	base := strings.TrimRight(strings.TrimSpace(renderBaseURL), "/")
	if base == "" {
		base = GetPoCRenderBaseURL()
	}
	if base == "" {
		return nil, 0, 0, fmt.Errorf("%w: local web UI base URL not configured", ErrPoCRendererUnavailable)
	}
	if !strings.HasPrefix(base, "http://127.0.0.1:") &&
		!strings.HasPrefix(base, "http://localhost:") &&
		!strings.HasPrefix(base, "http://[::1]:") {
		return nil, 0, 0, errors.New("render base URL must be loopback HTTP")
	}

	if payload.Language != "asm" && payload.Language != "snippet" && payload.Language != "world-map" {
		payload.Language = "pseudocode"
	}
	if payload.Theme != "dark" {
		payload.Theme = "light"
	}
	if payload.AutoWidth {
		if payload.WidthPx > 0 {
			if payload.WidthPx < 560 {
				payload.WidthPx = 560
			} else if payload.WidthPx > 1600 {
				payload.WidthPx = 1600
			}
		}
	} else {
		if payload.WidthPx <= 0 {
			payload.WidthPx = 1160
		} else if payload.WidthPx < 720 {
			payload.WidthPx = 720
		} else if payload.WidthPx > 1600 {
			payload.WidthPx = 1600
		}
	}
	if payload.StartLine > 0 && payload.EndLine >= payload.StartLine {
		payload.HighlightLines, payload.Callouts = NormalizePoCAnnotations(payload.HighlightLines, payload.Callouts, payload.StartLine, payload.EndLine)
	}
	// Keep rendered PoC frames focused strictly on content (no synthetic top header strip).
	payload.ShowHeader = false
	payload.Header = ""

	scriptPath := findHelperScript(scriptDir, "render_poc_png.py")
	if scriptPath == "" {
		return nil, 0, 0, fmt.Errorf("%w: scripts/render_poc_png.py not found", ErrPoCRendererUnavailable)
	}
	pyBin := findHostPython()
	if pyBin == "" {
		return nil, 0, 0, fmt.Errorf("%w: python interpreter not found", ErrPoCRendererUnavailable)
	}

	tmpDir, err := MkdirScratch("artex-poc-png-*")
	if err != nil {
		return nil, 0, 0, err
	}
	defer os.RemoveAll(tmpDir)

	inJSON := filepath.Join(tmpDir, "payload.json")
	outPNG := filepath.Join(tmpDir, "poc.png")
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, 0, err
	}
	if err := os.WriteFile(inJSON, rawJSON, 0o600); err != nil {
		return nil, 0, 0, err
	}

	runCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, pyBin, scriptPath, inJSON, outPNG, base+"/poc-render")
	HideCmdWindow(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := trimSnippet(stderr.Bytes(), 400)
		return nil, 0, 0, fmt.Errorf("%w: render_poc_png failed: %v (%s)", ErrPoCRendererUnavailable, err, detail)
	}
	imgBytes, err := os.ReadFile(outPNG)
	if err != nil {
		return nil, 0, 0, err
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(imgBytes))
	if err != nil || format != "png" || cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, 0, 0, fmt.Errorf("rendered PoC is not a valid PNG (format=%q err=%v)", format, err)
	}
	return imgBytes, cfg.Width, cfg.Height, nil
}
