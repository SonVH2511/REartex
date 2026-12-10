package re

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// FuncSlice is the lightweight per-function coordinate & naming descriptor fed
// into AnalyzeBinaryLibraryAttribution.
type FuncSlice struct {
	ID            int64
	VA            uint64
	Size          uint64
	Name          string
	DemangledName string
	Section       string
	IsLib         bool // true when IDA FLIRT / provider marked FUNC_LIB
}

// FuncAttribution records the resolved origin of a single function.
type FuncAttribution struct {
	OriginClass string `json:"origin_class"`           // user | native_lib | dynamic_api
	Owner       string `json:"library_owner,omitempty"` // e.g. "wry", "tauri", "v8", "icu_69", "rust::std", "crt", "entry::main"
	Reason      string `json:"origin_reason,omitempty"` // source_path_ref | rtti_vtable | lib_string_ref | linker_cluster | adjacent_lib_cluster | std_cluster | flirt_lib | symbol_namespace | crt_symbol | entry_symbol | plt_extern | user_source_path | unattributed
	Confidence  string `json:"confidence,omitempty"`    // observed | derived | inferred
}

// LibraryOwnerStat summarizes one detected statically linked library/crate.
type LibraryOwnerStat struct {
	Owner     string `json:"owner"`
	FuncCount int    `json:"func_count"`
	StartVA   string `json:"start_va"`
	EndVA     string `json:"end_va"`
}

// LibraryRange represents a coalesced contiguous VA region in executable code.
type LibraryRange struct {
	StartVA     uint64 `json:"start_va"`
	EndVA       uint64 `json:"end_va"`
	StartVAHex  string `json:"start_va_hex"`
	EndVAHex    string `json:"end_va_hex"`
	OriginClass string `json:"origin_class"`
	Owner       string `json:"owner,omitempty"`
	FuncCount   int    `json:"func_count"`
	SampleFunc  string `json:"sample_func,omitempty"`
}

// AttributionSummary is the compact AI- & UI-facing map of user vs static library code.
type AttributionSummary struct {
	TotalFunctions      int                `json:"total_functions"`
	UserFunctions       int                `json:"user_functions"`
	NativeLibFunctions  int                `json:"native_lib_functions"`
	DynamicAPIFunctions int                `json:"dynamic_api_functions"`
	DirectAnchors       int                `json:"direct_anchors"`
	ClusteredLibFuncs   int                `json:"clustered_lib_functions"`
	TopLibraries        []LibraryOwnerStat `json:"top_libraries,omitempty"`
	NotableRanges       []LibraryRange     `json:"notable_ranges,omitempty"`
}

// BinaryAttributionReport holds cached per-function ownership and VA ranges for an artifact.
type BinaryAttributionReport struct {
	ByFuncID map[int64]FuncAttribution
	ByVA     map[uint64]FuncAttribution
	Sorted   []funcAttrEntry
	Ranges   []LibraryRange
	Summary  AttributionSummary
}

type funcAttrEntry struct {
	VA   uint64
	End  uint64
	ID   int64
	Name string
	Attr FuncAttribution
}

// LookupVA resolves the attribution of the function containing addr (exact or mid-function VA).
func (r *BinaryAttributionReport) LookupVA(addr uint64) (FuncAttribution, bool) {
	if r == nil {
		return FuncAttribution{}, false
	}
	if a, ok := r.ByVA[addr]; ok {
		return a, true
	}
	if len(r.Sorted) == 0 {
		return FuncAttribution{}, false
	}
	idx := sort.Search(len(r.Sorted), func(i int) bool {
		return r.Sorted[i].VA > addr
	})
	for back := idx - 1; back >= 0 && back >= idx-3; back-- {
		e := r.Sorted[back]
		if addr >= e.VA && addr < e.End {
			return e.Attr, true
		}
	}
	return FuncAttribution{}, false
}

// LookupFuncID resolves the attribution by symbol ID.
func (r *BinaryAttributionReport) LookupFuncID(id int64) (FuncAttribution, bool) {
	if r == nil {
		return FuncAttribution{}, false
	}
	a, ok := r.ByFuncID[id]
	return a, ok
}

type attrCacheKey struct {
	sha       string
	funcCount int
}

var (
	attrCacheMu sync.RWMutex
	attrCache   = make(map[attrCacheKey]*BinaryAttributionReport)
)

// GetCachedBinaryAttribution returns a previously computed full-binary
// attribution report by artifact SHA-256 (if available) without re-reading disk bytes.
func GetCachedBinaryAttribution(sha string) *BinaryAttributionReport {
	if sha == "" {
		return nil
	}
	attrCacheMu.RLock()
	defer attrCacheMu.RUnlock()
	var best *BinaryAttributionReport
	bestCount := -1
	for k, v := range attrCache {
		if k.sha == sha && k.funcCount > bestCount {
			best = v
			bestCount = k.funcCount
		}
	}
	return best
}

// InvalidateAttributionCache removes cached attribution entries for an artifact SHA (e.g. after re-indexing).
func InvalidateAttributionCache(sha string) {
	if sha == "" {
		return
	}
	attrCacheMu.Lock()
	defer attrCacheMu.Unlock()
	for k := range attrCache {
		if k.sha == sha {
			delete(attrCache, k)
		}
	}
}

var (
	reCargoCratePath = regexp.MustCompile(`registry/src/[^/\\]+/([^/\\]+)[/\\]`)
	reRustDepsPath   = regexp.MustCompile(`/rust/deps/([^/\\]+)[/\\]`)
	reRustLibPath    = regexp.MustCompile(`library/([^/\\]+)[/\\]`)
	reCrateVerSuffix = regexp.MustCompile(`-\d+\.\d+.*$`)
	reGoStdPath      = regexp.MustCompile(`(?:^|/)go(?:\d+\.\d+(?:\.\d+)?)?/src/([a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?)/`)
	reThirdPartyDir  = regexp.MustCompile(`(?:third_party|vendor|node_modules)/([^/\\]+)[/\\]`)
	reItaniumRTTINs  = regexp.MustCompile(`^N(\d+)([A-Za-z_][A-Za-z0-9_]{1,40})`)
)

type pathTier uint8

const (
	tierNone pathTier = iota
	tierWeakStd
	tierStrongLib
	tierUser
)

type pathClassification struct {
	tier  pathTier
	owner string
}

func classifySourcePath(rawPath string) pathClassification {
	p := strings.TrimSpace(rawPath)
	if len(p) < 4 {
		return pathClassification{}
	}
	pl := strings.ToLower(p)

	// 1. Rust third-party crates (.cargo/registry/src/.../<crate>-<ver>/... or /rust/deps/<crate>-<ver>/...)
	if m := reCargoCratePath.FindStringSubmatch(p); len(m) == 2 {
		owner := reCrateVerSuffix.ReplaceAllString(m[1], "")
		if owner != "" {
			return pathClassification{tier: tierStrongLib, owner: owner}
		}
	}
	if m := reRustDepsPath.FindStringSubmatch(p); len(m) == 2 {
		owner := reCrateVerSuffix.ReplaceAllString(m[1], "")
		if owner != "" {
			return pathClassification{tier: tierStrongLib, owner: owner}
		}
	}

	// 2. Rust toolchain std/core/alloc (.rustup/.../library/<lib>/..., /rustc/<hash>/library/<lib>/...)
	// Marked weak_std because Rust aggressively inlines Option::unwrap / slice bounds into user functions!
	if strings.Contains(pl, ".rustup/") || strings.Contains(pl, "/rustc/") || strings.Contains(pl, "rustlib/src/rust/library/") {
		lib := "std"
		if m := reRustLibPath.FindStringSubmatch(p); len(m) == 2 {
			lib = m[1]
		}
		return pathClassification{tier: tierWeakStd, owner: "rust::" + lib}
	}

	// 3. Known C/C++/Browser/Framework source trees
	switch {
	case strings.Contains(pl, "v8/src/") || strings.Contains(pl, "v8/include/") || strings.Contains(pl, "/cppgc/"):
		return pathClassification{tier: tierStrongLib, owner: "v8"}
	case strings.Contains(pl, "tauri-apps/wry"):
		return pathClassification{tier: tierStrongLib, owner: "wry"}
	case strings.Contains(pl, "tauri-apps/tauri"):
		return pathClassification{tier: tierStrongLib, owner: "tauri"}
	case strings.Contains(pl, "tauri-apps/tao"):
		return pathClassification{tier: tierStrongLib, owner: "tao"}
	case strings.Contains(pl, "/openssl/") || strings.Contains(pl, "crypto/evp/") || strings.Contains(pl, "ssl/record/"):
		return pathClassification{tier: tierStrongLib, owner: "openssl"}
	case strings.Contains(pl, "boringssl"):
		return pathClassification{tier: tierStrongLib, owner: "boringssl"}
	case strings.Contains(pl, "sqlite3"):
		return pathClassification{tier: tierStrongLib, owner: "sqlite"}
	case strings.Contains(pl, "/boost/"):
		return pathClassification{tier: tierStrongLib, owner: "boost"}
	case strings.Contains(pl, "/llvm/") || strings.Contains(pl, "/clang/"):
		return pathClassification{tier: tierStrongLib, owner: "llvm"}
	case strings.Contains(pl, "/icu/") || strings.Contains(pl, "/icu4c/"):
		return pathClassification{tier: tierStrongLib, owner: "icu"}
	case strings.Contains(pl, "/usr/include/") || strings.Contains(pl, "/usr/src/") || strings.Contains(pl, "glibc") || strings.Contains(pl, "/musl/"):
		return pathClassification{tier: tierStrongLib, owner: "libc"}
	}

	if m := reThirdPartyDir.FindStringSubmatch(p); len(m) == 2 {
		return pathClassification{tier: tierStrongLib, owner: strings.ToLower(m[1])}
	}
	if m := reGoStdPath.FindStringSubmatch(p); len(m) == 2 {
		return pathClassification{tier: tierStrongLib, owner: "go::" + m[1]}
	}

	// 4. Relative user project source paths (e.g. "src/main.rs", "src/crypto.c", "cmd/app/main.go")
	if strings.HasPrefix(pl, "src/") || strings.HasPrefix(pl, "./src/") || strings.HasPrefix(pl, "app/") || strings.HasPrefix(pl, "cmd/") {
		return pathClassification{tier: tierUser, owner: p}
	}
	return pathClassification{}
}

func hasSourceExtension(b []byte) bool {
	if len(b) < 3 {
		return false
	}
	for _, ext := range [][]byte{
		[]byte(".rs"), []byte(".cc"), []byte(".cpp"), []byte(".cxx"),
		[]byte(".c"), []byte(".h"), []byte(".hpp"), []byte(".go"), []byte(".zig"),
	} {
		if bytes.HasSuffix(b, ext) {
			return true
		}
	}
	return false
}

func isKnownRTTILibNamespace(ns string) bool {
	nl := strings.ToLower(ns)
	for _, pfx := range []string{
		"icu_", "v8", "cppgc", "__cxxabiv1", "std", "boost", "google", "llvm",
		"absl", "webcore", "wtf", "sk", "blink", "grpc", "protobuf", "folly",
		"rapidjson", "nlohmann", "spdlog", "fmt", "qt", "qwidget", "openssl",
		"boringssl", "crypto", "curl", "sqlite", "harfbuzz", "freetype",
	} {
		if nl == pfx || strings.HasPrefix(nl, pfx) {
			return true
		}
	}
	return false
}

func classifyDiagnosticLibString(s string) string {
	// Strict, low-false-positive prefixes identifying major static C/C++ engines
	// (especially -fno-rtti engines like V8, SQLite, OpenSSL, zlib, libpng, GTK/WebKit).
	switch {
	case strings.HasPrefix(s, "v8::") || strings.HasPrefix(s, "V8.") ||
		strings.HasPrefix(s, "v8_") || strings.HasPrefix(s, "TurboFan") ||
		strings.HasPrefix(s, "Fatal error in ") && strings.Contains(s, "v8"):
		return "v8"
	case strings.HasPrefix(s, "cppgc::") || strings.HasPrefix(s, "cppgc_"):
		return "v8"
	case strings.HasPrefix(s, "OpenSSL ") || strings.HasPrefix(s, "OPENSSL_"):
		return "openssl"
	case strings.HasPrefix(s, "BoringSSL"):
		return "boringssl"
	case strings.HasPrefix(s, "SQLite format ") || strings.HasPrefix(s, "sqlite_"):
		return "sqlite"
	case strings.HasPrefix(s, "inflate ") && strings.Contains(s, "Mark Adler") ||
		strings.HasPrefix(s, "deflate ") && strings.Contains(s, "Jean-loup"):
		return "zlib"
	case strings.HasPrefix(s, "libpng version ") || strings.HasPrefix(s, "libpng warning:"):
		return "libpng"
	case strings.HasPrefix(s, "WebKit") && len(s) >= 10:
		return "webkit2gtk"
	case strings.HasPrefix(s, "Gtk") && len(s) >= 8 && !strings.Contains(s, " "):
		return "gtk"
	case strings.HasPrefix(s, "Gdk") && len(s) >= 8 && !strings.Contains(s, " "):
		return "gdk"
	case strings.HasPrefix(s, "GLib-") || strings.HasPrefix(s, "GObject-"):
		return "glib"
	case strings.HasPrefix(s, "boost::"):
		return "boost"
	case strings.HasPrefix(s, "LLVM ERROR:"):
		return "llvm"
	case strings.HasPrefix(s, "google.protobuf."):
		return "protobuf"
	case strings.HasPrefix(s, "PyExc_") || strings.HasPrefix(s, "_Py"):
		return "cpython"
	}
	return ""
}

func classifySymbolByName(name, demangled, section string, isLib bool, goMainPath string) (FuncAttribution, bool) {
	secLower := strings.ToLower(strings.TrimSpace(section))
	nl := strings.ToLower(strings.TrimSpace(name))
	dl := strings.ToLower(strings.TrimSpace(demangled))

	if strings.HasPrefix(secLower, ".plt") || secLower == "extern" || secLower == ".idata" ||
		strings.HasPrefix(nl, "__imp_") || strings.HasPrefix(nl, "_imp_") || strings.HasPrefix(nl, "j_") {
		return FuncAttribution{
			OriginClass: "dynamic_api",
			Owner:       attrOrDefault(section, "import"),
			Reason:      "plt_extern",
			Confidence:  ConfidenceObserved,
		}, true
	}

	if nl == "main" || nl == "_main" || nl == "main.main" ||
		nl == "winmain" || nl == "wwinmain" || nl == "dllmain" || nl == "jni_onload" {
		return FuncAttribution{
			OriginClass: "user",
			Owner:       "entry::main",
			Reason:      "entry_symbol",
			Confidence:  ConfidenceObserved,
		}, true
	}

	if goMainPath != "" && (strings.HasPrefix(name, goMainPath+".") || strings.HasPrefix(name, goMainPath+"/") || strings.HasPrefix(name, "main.")) {
		return FuncAttribution{
			OriginClass: "user",
			Owner:       "go::main",
			Reason:      "go_main_pkg",
			Confidence:  ConfidenceObserved,
		}, true
	}

	switch nl {
	case "_start", "start", "_init", "_fini", "__libc_csu_init", "__libc_csu_fini",
		"register_tm_clones", "deregister_tm_clones", "frame_dummy", "__do_global_dtors_aux",
		"__libc_start_main", "__security_init_cookie", "__scrt_common_main_seh":
		return FuncAttribution{
			OriginClass: "native_lib",
			Owner:       "crt",
			Reason:      "crt_symbol",
			Confidence:  ConfidenceObserved,
		}, true
	}

	combined := nl + " " + dl
	for _, rule := range []struct {
		substr string
		owner  string
	}{
		{"wry::", "wry"},
		{"tauri::", "tauri"},
		{"tao::", "tao"},
		{"webkit", "webkit2gtk"},
		{"gtk::", "gtk"},
		{"glib::", "glib"},
		{"gio::", "gio"},
		{"tokio::", "tokio"},
		{"serde_json::", "serde_json"},
		{"serde::", "serde"},
		{"hyper::", "hyper"},
		{"reqwest::", "reqwest"},
		{"futures::", "futures"},
		{"v8::", "v8"},
		{"cppgc::", "v8"},
		{"icu_", "icu"},
		{"boost::", "boost"},
		{"llvm::", "llvm"},
		{"std::", "std"},
		{"core::", "rust::core"},
		{"alloc::", "rust::alloc"},
		{"rust_begin_unwind", "rust::std"},
		{"__rust_", "rust::std"},
		{"_zn3std", "std"},
		{"_zn4core", "rust::core"},
		{"_zn5alloc", "rust::alloc"},
		{"__libc_", "libc"},
		{"_dl_", "libc"},
		{"__pthread_", "libc"},
		{"__gi_", "libc"},
		{"_unwind_", "libunwind"},
		{"__cxa_", "libstdc++"},
		{"__scrt_", "msvcrt"},
		{"__security_", "msvcrt"},
		{"runtime.", "go::runtime"},
		{"reflect.", "go::reflect"},
		{"syscall.", "go::syscall"},
		{"internal/", "go::internal"},
		{"net/http.", "go::net/http"},
		{"golang.org/x/", "go::x"},
	} {
		if strings.Contains(combined, rule.substr) {
			return FuncAttribution{
				OriginClass: "native_lib",
				Owner:       rule.owner,
				Reason:      "symbol_namespace",
				Confidence:  ConfidenceObserved,
			}, true
		}
	}

	if isLib {
		return FuncAttribution{
			OriginClass: "native_lib",
			Owner:       "flirt_lib",
			Reason:      "flirt_lib",
			Confidence:  ConfidenceObserved,
		}, true
	}

	return FuncAttribution{}, false
}

func isMegaCppEngine(owner string) bool {
	ol := strings.ToLower(owner)
	return ol == "v8" || strings.HasPrefix(ol, "icu") || ol == "llvm" || ol == "blink" || ol == "sk" || ol == "webkit2gtk" || ol == "openssl" || ol == "boringssl"
}

func attrOrDefault(s, def string) string {
	if strings.TrimSpace(s) != "" {
		return s
	}
	return def
}

// AnalyzeBinaryLibraryAttribution performs fast (~50-150ms), execution-free,
// general-purpose attribution separating author/user code from statically
// linked libraries (Rust crates, C++ RTTI vtables, C/C++ engines, Go stdlib,
// CRT, and IDA FLIRT) via direct source-path/RTTI anchors + bounded linker
// address-range clustering. Results are cached per (sha256Key, funcCount).
func AnalyzeBinaryLibraryAttribution(
	sha256Key string,
	raw []byte,
	am *AddressMap,
	meta ArtifactMetadata,
	funcs []FuncSlice,
) *BinaryAttributionReport {
	if len(funcs) == 0 {
		return &BinaryAttributionReport{
			ByFuncID: map[int64]FuncAttribution{},
			ByVA:     map[uint64]FuncAttribution{},
		}
	}

	cacheKey := attrCacheKey{sha: sha256Key, funcCount: len(funcs)}
	if sha256Key != "" {
		attrCacheMu.RLock()
		if cached, ok := attrCache[cacheKey]; ok {
			attrCacheMu.RUnlock()
			return cached
		}
		attrCacheMu.RUnlock()
	}

	// Ensure functions are sorted by VA ascending
	sortedFuncs := make([]FuncSlice, len(funcs))
	copy(sortedFuncs, funcs)
	sort.Slice(sortedFuncs, func(i, j int) bool {
		if sortedFuncs[i].VA != sortedFuncs[j].VA {
			return sortedFuncs[i].VA < sortedFuncs[j].VA
		}
		return sortedFuncs[i].ID < sortedFuncs[j].ID
	})

	findFuncIdx := func(addr uint64) int {
		idx := sort.Search(len(sortedFuncs), func(i int) bool {
			return sortedFuncs[i].VA > addr
		})
		for back := idx - 1; back >= 0 && back >= idx-3; back-- {
			sz := sortedFuncs[back].Size
			if sz < 16 {
				sz = 16
			}
			if addr >= sortedFuncs[back].VA && addr < sortedFuncs[back].VA+sz {
				return back
			}
		}
		return -1
	}

	goMainPath := ""
	if meta.GoBuild != nil {
		goMainPath = strings.TrimSpace(meta.GoBuild.MainPath)
	}

	direct := make(map[int]FuncAttribution, len(sortedFuncs)/4)
	weakStd := make(map[int]string, 512)
	userAnchors := make(map[int]bool, 32)

	// Pass 1: Symbol-name, section, Go package & IDA FLIRT anchors
	for i, fn := range sortedFuncs {
		if attr, ok := classifySymbolByName(fn.Name, fn.DemangledName, fn.Section, fn.IsLib, goMainPath); ok {
			direct[i] = attr
			if attr.OriginClass == "user" {
				userAnchors[i] = true
			}
		}
	}

	// Pass 2 & 3: Binary-level relocation / PanicLocation / C++ RTTI / direct source-path & engine-string anchors
	if len(raw) >= 64 {
		scanBinaryAnchors(raw, am, meta, sortedFuncs, findFuncIdx, direct, weakStd, userAnchors)
	}

	directAnchorCount := len(direct)

	// Pass 4: Bounded Linker Object-File Address-Range Clustering
	// Linkers lay out object files / crates contiguously in .text. Between two
	// strong library anchors with NO user anchor in between, fill unattributed gaps.
	final := make(map[int]FuncAttribution, len(sortedFuncs))
	for k, v := range direct {
		final[k] = v
	}

	strongLibIdxs := make([]int, 0, len(direct))
	for i, a := range direct {
		if a.OriginClass == "native_lib" && a.Owner != "crt" {
			strongLibIdxs = append(strongLibIdxs, i)
		}
	}
	sort.Ints(strongLibIdxs)

	// Build sorted user anchor index slice for O(log U) range checks
	userIdxList := make([]int, 0, len(userAnchors))
	for u := range userAnchors {
		userIdxList = append(userIdxList, u)
	}
	sort.Ints(userIdxList)
	hasUserBetween := func(lo, hi int) bool {
		if len(userIdxList) == 0 {
			return false
		}
		pos := sort.SearchInts(userIdxList, lo+1)
		return pos < len(userIdxList) && userIdxList[pos] < hi
	}

	clusteredCount := 0
	for p := 0; p+1 < len(strongLibIdxs); p++ {
		i1, i2 := strongLibIdxs[p], strongLibIdxs[p+1]
		if i2 <= i1+1 || hasUserBetween(i1, i2) {
			continue
		}
		o1, o2 := direct[i1].Owner, direct[i2].Owner
		va1, va2 := sortedFuncs[i1].VA, sortedFuncs[i2].VA
		if va2 < va1 {
			continue
		}
		gap := va2 - va1

		if o1 == o2 {
			maxGap := uint64(192 * 1024)
			if isMegaCppEngine(o1) {
				maxGap = 512 * 1024
			}
			if gap <= maxGap {
				for k := i1 + 1; k < i2; k++ {
					if _, exists := final[k]; !exists {
						final[k] = FuncAttribution{
							OriginClass: "native_lib",
							Owner:       o1,
							Reason:      "linker_cluster",
							Confidence:  ConfidenceDerived,
						}
						clusteredCount++
					}
				}
			}
		} else if gap <= 12*1024 {
			mid := va1 + gap/2
			for k := i1 + 1; k < i2; k++ {
				if _, exists := final[k]; !exists {
					owner := o1
					if sortedFuncs[k].VA > mid {
						owner = o2
					}
					final[k] = FuncAttribution{
						OriginClass: "native_lib",
						Owner:       owner,
						Reason:      "adjacent_lib_cluster",
						Confidence:  ConfidenceDerived,
					}
					clusteredCount++
				}
			}
		}
	}

	// Pass 4C: Safe inlined rust::std / rust::core / rust::alloc attribution.
	// Only attribute a weak_std function to native_lib when it is NOT near a user
	// anchor (±24 KB) and sits inside a genuine runtime/std neighborhood!
	hasUserNearVA := func(va uint64, radius uint64) bool {
		for _, ui := range userIdxList {
			uva := sortedFuncs[ui].VA
			if uva >= va && uva-va <= radius {
				return true
			}
			if va >= uva && va-uva <= radius {
				return true
			}
		}
		return false
	}

	weakIdxs := make([]int, 0, len(weakStd))
	for wi := range weakStd {
		if _, exists := final[wi]; !exists {
			weakIdxs = append(weakIdxs, wi)
		}
	}
	sort.Ints(weakIdxs)
	for pos, wi := range weakIdxs {
		va := sortedFuncs[wi].VA
		if hasUserNearVA(va, 24*1024) {
			continue
		}
		// Require at least 1 other weak_std neighbor within 16 KB (dense libstd/libcore region)
		hasNeighbor := false
		if pos > 0 && va-sortedFuncs[weakIdxs[pos-1]].VA <= 16*1024 {
			hasNeighbor = true
		}
		if pos+1 < len(weakIdxs) && sortedFuncs[weakIdxs[pos+1]].VA-va <= 16*1024 {
			hasNeighbor = true
		}
		if hasNeighbor {
			final[wi] = FuncAttribution{
				OriginClass: "native_lib",
				Owner:       weakStd[wi],
				Reason:      "std_cluster",
				Confidence:  ConfidenceDerived,
			}
			clusteredCount++
		}
	}

	// Build report maps, stats, and coalesced VA ranges
	rep := &BinaryAttributionReport{
		ByFuncID: make(map[int64]FuncAttribution, len(sortedFuncs)),
		ByVA:     make(map[uint64]FuncAttribution, len(sortedFuncs)),
		Sorted:   make([]funcAttrEntry, len(sortedFuncs)),
	}
	rep.Summary.TotalFunctions = len(sortedFuncs)
	rep.Summary.DirectAnchors = directAnchorCount
	rep.Summary.ClusteredLibFuncs = clusteredCount

	type ownerAgg struct {
		count int
		minVA uint64
		maxVA uint64
	}
	libAgg := make(map[string]*ownerAgg, 64)

	for i, fn := range sortedFuncs {
		attr, ok := final[i]
		if !ok {
			attr = FuncAttribution{
				OriginClass: "user",
				Reason:      "unattributed",
				Confidence:  ConfidenceInferred,
			}
		}
		rep.ByFuncID[fn.ID] = attr
		rep.ByVA[fn.VA] = attr
		endVA := fn.VA + fn.Size
		if endVA <= fn.VA {
			endVA = fn.VA + 1
		}
		rep.Sorted[i] = funcAttrEntry{
			VA:   fn.VA,
			End:  endVA,
			ID:   fn.ID,
			Name: fn.Name,
			Attr: attr,
		}

		switch attr.OriginClass {
		case "native_lib":
			rep.Summary.NativeLibFunctions++
			if attr.Owner != "" {
				ag := libAgg[attr.Owner]
				if ag == nil {
					libAgg[attr.Owner] = &ownerAgg{count: 1, minVA: fn.VA, maxVA: endVA}
				} else {
					ag.count++
					if fn.VA < ag.minVA {
						ag.minVA = fn.VA
					}
					if endVA > ag.maxVA {
						ag.maxVA = endVA
					}
				}
			}
		case "dynamic_api":
			rep.Summary.DynamicAPIFunctions++
		default:
			rep.Summary.UserFunctions++
		}
	}

	// Top detected static libraries sorted by function count DESC
	topLibs := make([]LibraryOwnerStat, 0, len(libAgg))
	for owner, ag := range libAgg {
		topLibs = append(topLibs, LibraryOwnerStat{
			Owner:     owner,
			FuncCount: ag.count,
			StartVA:   fmt.Sprintf("0x%x", ag.minVA),
			EndVA:     fmt.Sprintf("0x%x", ag.maxVA),
		})
	}
	sort.Slice(topLibs, func(i, j int) bool {
		if topLibs[i].FuncCount != topLibs[j].FuncCount {
			return topLibs[i].FuncCount > topLibs[j].FuncCount
		}
		return topLibs[i].Owner < topLibs[j].Owner
	})
	if len(topLibs) > 25 {
		topLibs = topLibs[:25]
	}
	rep.Summary.TopLibraries = topLibs

	// Build coalesced contiguous LibraryRanges across executable functions
	rep.Ranges = buildLibraryRanges(rep.Sorted)
	rep.Summary.NotableRanges = selectNotableRanges(rep.Ranges, 24)

	if sha256Key != "" && len(raw) >= 64 {
		attrCacheMu.Lock()
		if len(attrCache) > 24 {
			// Simple bounded eviction
			for k := range attrCache {
				delete(attrCache, k)
				break
			}
		}
		attrCache[cacheKey] = rep
		attrCacheMu.Unlock()
	}
	return rep
}

func scanBinaryAnchors(
	raw []byte,
	am *AddressMap,
	meta ArtifactMetadata,
	sortedFuncs []FuncSlice,
	findFuncIdx func(uint64) int,
	direct map[int]FuncAttribution,
	weakStd map[int]string,
	userAnchors map[int]bool,
) {
	spans := buildScanSpans(raw, am, meta)
	if len(spans) == 0 {
		return
	}

	// Locate primary read-only string spans (.rodata / .rdata / __cstring) and data pointer spans (.data.rel.ro / .rdata / .data)
	var roSpans, ptrSpans, execSpans []scanSpan
	for _, sp := range spans {
		nl := strings.ToLower(sp.name)
		if sp.exec {
			execSpans = append(execSpans, sp)
		}
		if strings.Contains(nl, "rodata") || strings.Contains(nl, "rdata") || strings.Contains(nl, "cstring") || strings.Contains(nl, "const") {
			roSpans = append(roSpans, sp)
		}
		if sp.data {
			ptrSpans = append(ptrSpans, sp)
		}
	}
	if len(execSpans) == 0 {
		return
	}

	// Helper: read slice from raw given VA inside roSpans
	readRO := func(va, length uint64) ([]byte, bool) {
		for _, sp := range roSpans {
			if va >= sp.va && va+length <= sp.va+sp.size {
				off := sp.fileOffset + (va - sp.va)
				if off+length <= uint64(len(raw)) {
					return raw[off : off+length], true
				}
			}
		}
		return nil, false
	}
	readDataU64 := func(va uint64) (uint64, bool) {
		for _, sp := range ptrSpans {
			if va >= sp.va && va+8 <= sp.va+sp.size {
				off := sp.fileOffset + (va - sp.va)
				if off+8 <= uint64(len(raw)) {
					return binary.LittleEndian.Uint64(raw[off : off+8]), true
				}
			}
		}
		return 0, false
	}
	isExecVA := func(va uint64) bool {
		for _, sp := range execSpans {
			if va >= sp.va && va < sp.va+sp.size {
				return true
			}
		}
		return false
	}
	isDataPtrVA := func(va uint64) bool {
		for _, sp := range ptrSpans {
			if va >= sp.va && va < sp.va+sp.size {
				return true
			}
		}
		return false
	}

	// 2A. Collect relocation pointer map from ELF .rela.dyn (R_X86_64_RELATIVE=8, R_AARCH64_RELATIVE=1027)
	// and/or direct 64-bit pointer scan in .data.rel.ro / .rdata for PE / non-PIE ELF!
	relocMap := make(map[uint64]uint64, 4096)
	isELF := len(raw) >= 16 && raw[0] == 0x7f && raw[1] == 'E' && raw[2] == 'L' && raw[3] == 'F'
	if isELF {
		if ef, err := elf.NewFile(bytes.NewReader(raw)); err == nil {
			defer ef.Close()
			if ef.Class == elf.ELFCLASS64 && ef.ByteOrder == binary.LittleEndian {
				for _, sec := range ef.Sections {
					if sec.Type != elf.SHT_RELA || sec.Size == 0 || sec.Size > 64<<20 {
						continue
					}
					if sec.Offset+sec.Size > uint64(len(raw)) {
						continue
					}
					buf := raw[sec.Offset : sec.Offset+sec.Size]
					for off := 0; off+24 <= len(buf); off += 24 {
						rOff := binary.LittleEndian.Uint64(buf[off : off+8])
						rInfo := binary.LittleEndian.Uint64(buf[off+8 : off+16])
						rType := uint32(rInfo & 0xffffffff)
						// R_X86_64_RELATIVE (8) or R_AARCH64_RELATIVE (1027)
						if rType == 8 || rType == 1027 {
							rAdd := binary.LittleEndian.Uint64(buf[off+16 : off+24])
							relocMap[rOff] = rAdd
						}
					}
				}
			}
		}
	}

	// Fallback direct pointer table scan (covers non-PIE ELF, PE64, and Mach-O where pointers live directly in .rdata/.data.rel.ro)
	if len(relocMap) == 0 {
		for _, sp := range ptrSpans {
			if sp.size > 16<<20 || sp.fileOffset+sp.size > uint64(len(raw)) {
				continue
			}
			buf := raw[sp.fileOffset : sp.fileOffset+sp.size]
			for off := 0; off+8 <= len(buf); off += 8 {
				ptr := binary.LittleEndian.Uint64(buf[off : off+8])
				if ptr == 0 {
					continue
				}
				if _, ok := readRO(ptr, 4); ok || isExecVA(ptr) || isDataPtrVA(ptr) {
					relocMap[sp.va+uint64(off)] = ptr
				}
			}
		}
	}

	// 2B. Scan .rodata/.rdata for:
	//  - Direct null-terminated source paths (*.cc/*.cpp/*.c/*.h/*.rs/*.go)
	//  - High-confidence C/C++ library diagnostic strings
	//  - C++ Itanium ABI RTTI typeinfo name strings (N<len><ns>...E)
	directStrOwners := make(map[uint64]pathClassification, 1024)
	rttiNameVAs := make(map[uint64]string, 512)

	for _, sp := range roSpans {
		if sp.fileOffset+sp.size > uint64(len(raw)) {
			continue
		}
		buf := raw[sp.fileOffset : sp.fileOffset+sp.size]
		start := 0
		for i := 0; i <= len(buf); i++ {
			if i == len(buf) || buf[i] == 0 {
				segLen := i - start
				if segLen >= 5 && segLen <= 220 {
					seg := buf[start:i]
					// Check printable ASCII
					printable := true
					for _, c := range seg {
						if c < 0x20 || c > 0x7e {
							printable = false
							break
						}
					}
					if printable {
						strVA := sp.va + uint64(start)
						// Check Itanium RTTI typeinfo name: N<len><ns>...E
						if seg[0] == 'N' && seg[len(seg)-1] == 'E' && seg[1] >= '1' && seg[1] <= '9' {
							s := string(seg)
							if m := reItaniumRTTINs.FindStringSubmatch(s); len(m) == 3 {
								if nlen, err := strconv.Atoi(m[1]); err == nil && nlen >= 2 && nlen <= len(m[2]) {
									ns := m[2][:nlen]
									if isKnownRTTILibNamespace(ns) {
										rttiNameVAs[strVA] = ns
									}
								}
							}
						}
						// Direct source file path
						if hasSourceExtension(seg) {
							if cls := classifySourcePath(string(seg)); cls.tier != tierNone {
								directStrOwners[strVA] = cls
							}
						} else if eng := classifyDiagnosticLibString(string(seg)); eng != "" {
							directStrOwners[strVA] = pathClassification{tier: tierStrongLib, owner: eng}
						}
					}
				}
				start = i + 1
			}
		}
	}

	// 2C. Resolve 2-hop Rust/fat-slice PanicLocation structs AND C++ RTTI typeinfo -> vtables via relocMap!
	locOwners := make(map[uint64]pathClassification, 2048)
	typeinfoVAs := make(map[uint64]string, 512)

	for slotVA, targetVA := range relocMap {
		// Check C++ typeinfo: [vtable_ptr @ ti, typeinfo_name_ptr @ ti+8]
		if ns, ok := rttiNameVAs[targetVA]; ok && slotVA >= 8 {
			typeinfoVAs[slotVA-8] = ns
		}
		// Check Rust PanicLocation / fat string slice: [ptr @ slot, len @ slot+8]
		if strLen, ok := readDataU64(slotVA + 8); ok && strLen >= 4 && strLen <= 260 {
			if rawStr, ok2 := readRO(targetVA, strLen); ok2 && hasSourceExtension(rawStr) {
				if cls := classifySourcePath(string(rawStr)); cls.tier != tierNone {
					locOwners[slotVA] = cls
				}
			}
		}
	}

	// Map C++ RTTI vtable virtual method pointers straight to their owning functions!
	for slotVA, targetVA := range relocMap {
		ns, ok := typeinfoVAs[targetVA]
		if !ok {
			continue
		}
		for vSlot := slotVA + 8; ; vSlot += 8 {
			fnVA, exists := relocMap[vSlot]
			if !exists || !isExecVA(fnVA) {
				break
			}
			if fi := findFuncIdx(fnVA); fi >= 0 {
				if _, already := direct[fi]; !already {
					direct[fi] = FuncAttribution{
						OriginClass: "native_lib",
						Owner:       ns,
						Reason:      "rtti_vtable",
						Confidence:  ConfidenceObserved,
					}
				}
			}
		}
	}

	// 3. Fast single-pass scan of executable spans for RIP-relative x86-64 LEA/MOV into locOwners or directStrOwners
	recordCodeHit := func(codeVA, targetVA uint64) {
		cls, ok := locOwners[targetVA]
		reason := "source_path_ref"
		if !ok {
			cls, ok = directStrOwners[targetVA]
			if ok && cls.tier == tierStrongLib && !strings.Contains(cls.owner, "/") && !strings.HasSuffix(cls.owner, ".rs") {
				reason = "lib_string_ref"
			}
		}
		if !ok || cls.tier == tierNone {
			return
		}
		fi := findFuncIdx(codeVA)
		if fi < 0 {
			return
		}
		if cls.tier == tierUser {
			userAnchors[fi] = true
			direct[fi] = FuncAttribution{
				OriginClass: "user",
				Owner:       cls.owner,
				Reason:      "user_source_path",
				Confidence:  ConfidenceObserved,
			}
			return
		}
		if cls.tier == tierWeakStd {
			if _, has := weakStd[fi]; !has {
				weakStd[fi] = cls.owner
			}
			return
		}
		// tierStrongLib: never override an explicit user anchor!
		if userAnchors[fi] {
			return
		}
		if existing, exists := direct[fi]; !exists || existing.Reason == "flirt_lib" {
			direct[fi] = FuncAttribution{
				OriginClass: "native_lib",
				Owner:       cls.owner,
				Reason:      reason,
				Confidence:  ConfidenceObserved,
			}
		}
	}

	for _, sp := range execSpans {
		if sp.fileOffset+sp.size > uint64(len(raw)) {
			continue
		}
		buf := raw[sp.fileOffset : sp.fileOffset+sp.size]
		n := len(buf)
		for i := 0; i+7 <= n; i++ {
			b0 := buf[i]
			// REX.W (0x48) or REX.WR (0x4C) + LEA (0x8D) or MOV (0x8B) + ModRM [rip+disp32]
			if (b0 == 0x48 || b0 == 0x4C) && (buf[i+1] == 0x8D || buf[i+1] == 0x8B) && (buf[i+2]&0xC7) == 0x05 {
				disp := int64(int32(binary.LittleEndian.Uint32(buf[i+3 : i+7])))
				target := uint64(int64(sp.va) + int64(i) + 7 + disp)
				recordCodeHit(sp.va+uint64(i), target)
				i += 6 // loop increments +1
			}
		}
	}
}

func buildLibraryRanges(sorted []funcAttrEntry) []LibraryRange {
	if len(sorted) == 0 {
		return nil
	}
	var ranges []LibraryRange
	for _, e := range sorted {
		if e.Attr.OriginClass == "dynamic_api" {
			continue
		}
		owner := e.Attr.Owner
		if e.Attr.OriginClass == "user" && owner == "" {
			owner = "user_candidate"
		}
		if len(ranges) > 0 {
			last := &ranges[len(ranges)-1]
			sameGroup := last.OriginClass == e.Attr.OriginClass &&
				(last.Owner == owner || (last.OriginClass == "user" && e.Attr.OriginClass == "user"))
			if sameGroup && e.VA >= last.EndVA && e.VA-last.EndVA <= 32*1024 {
				if e.End > last.EndVA {
					last.EndVA = e.End
					last.EndVAHex = fmt.Sprintf("0x%x", last.EndVA)
				}
				last.FuncCount++
				if last.SampleFunc == "" || (strings.HasPrefix(last.SampleFunc, "sub_") && !strings.HasPrefix(e.Name, "sub_")) {
					last.SampleFunc = e.Name
				}
				if last.OriginClass == "user" && e.Attr.Owner != "" && last.Owner == "user_candidate" {
					last.Owner = e.Attr.Owner
				}
				continue
			}
		}
		ranges = append(ranges, LibraryRange{
			StartVA:     e.VA,
			EndVA:       e.End,
			StartVAHex:  fmt.Sprintf("0x%x", e.VA),
			EndVAHex:    fmt.Sprintf("0x%x", e.End),
			OriginClass: e.Attr.OriginClass,
			Owner:       owner,
			FuncCount:   1,
			SampleFunc:  e.Name,
		})
	}
	return ranges
}

func selectNotableRanges(ranges []LibraryRange, maxCount int) []LibraryRange {
	if len(ranges) <= maxCount {
		return ranges
	}
	// Always keep explicit user-anchored ranges (e.g. entry::main / user src/*.rs) + largest ranges
	type scored struct {
		r     LibraryRange
		score int
	}
	items := make([]scored, len(ranges))
	for i, r := range ranges {
		sc := r.FuncCount
		if r.OriginClass == "user" && r.Owner != "user_candidate" {
			sc += 100000
		}
		items[i] = scored{r: r, score: sc}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].score > items[j].score })
	picked := make([]LibraryRange, 0, maxCount)
	for i := 0; i < maxCount && i < len(items); i++ {
		picked = append(picked, items[i].r)
	}
	sort.Slice(picked, func(i, j int) bool { return picked[i].StartVA < picked[j].StartVA })
	return picked
}
