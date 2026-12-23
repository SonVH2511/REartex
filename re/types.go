// Package re implements ARTEX's native Reverse Engineering (RE) domain
// capabilities: execution-free binary and firmware format identification,
// static metadata extraction, exact VA/RVA/file-offset translation,
// content-addressed read-only artifact storage, static analysis provider
// diagnostics/importers, and epistemic provenance validation.
//
// Portions of the format recognition, virtual-to-file mapping, entropy, and
// evidence validation invariants are adapted from Reverse Engineer Anything
// (https://github.com/morluto/rea, commit aa78851b, MIT License, Copyright (c)
// 2026 morluto). See THIRD_PARTY_NOTICES.md at the repository root.
package re

import (
	"encoding/json"
	"strings"
	"time"
)

// Domain identifiers shared across persistence, server, agent, report, and UI.
const (
	DomainPentest = "pentest"
	DomainRE      = "re"
)

// NormalizeDomain returns "re" when explicitly selected and "pentest" for all
// empty or legacy values so existing Pentest workflows remain 100% unchanged.
func NormalizeDomain(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), DomainRE) {
		return DomainRE
	}
	return DomainPentest
}

// IsValidDomain reports whether raw is an accepted task/template domain.
// Empty string is accepted as the legacy Pentest default.
func IsValidDomain(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "" || s == DomainPentest || s == DomainRE
}

// Objective enumerates neutral RE use cases (Proposal §5). Malware analysis is
// one explicit option, never the default assumption for every binary.
const (
	ObjectiveSoftwareRE     = "software_re"
	ObjectiveNativeBinary   = "native_binary"
	ObjectiveManagedCode    = "managed_code"
	ObjectiveFirmware       = "firmware"
	ObjectiveProtocolFormat = "protocol_format"
	ObjectiveBinaryAudit    = "binary_audit"
	ObjectivePatchDiff      = "patch_diff"
	ObjectiveMalwareDefense = "malware_defensive"
	ObjectiveForensics      = "forensics"
	ObjectiveCTF            = "ctf"
	ObjectiveCompatibility  = "compatibility"
)

// ReportTemplate enumerates deliverable templates for RE projects (Proposal §10).
const (
	TemplateProgramDoc    = "program_documentation"
	TemplateFirmware      = "firmware_overview"
	TemplateProtocolSpec  = "protocol_format_spec"
	TemplateBinaryAudit   = "binary_audit"
	TemplatePatchDiff     = "patch_comparison"
	TemplateMalwareReport = "defensive_malware_report"
	TemplateAnalysisNotes = "analysis_notes"
)

// Profile configures task-scoped RE behavior, report framing, and trust boundaries.
type Profile struct {
	Objective            string `json:"objective,omitempty"`              // default: software_re
	ReportTemplate       string `json:"report_template,omitempty"`        // default: derived from Objective
	IncludeIOCs          bool   `json:"include_iocs,omitempty"`           // true only when appropriate (e.g. malware_defensive / forensics)
	AllowControlledShell bool   `json:"allow_controlled_shell,omitempty"` // default false: static-only native tools, no Bash execution
	NetworkPolicy        string `json:"network_policy,omitempty"`         // "offline" (default) | "restricted"
	PreferredProvider    string `json:"preferred_provider,omitempty"`     // "go-native" (default), "ghidra", "rizin", "ilspy", etc.
}

// Normalized returns a copy with safe defaults filled in.
func (p Profile) Normalized() Profile {
	out := p
	switch out.Objective {
	case ObjectiveSoftwareRE, ObjectiveNativeBinary, ObjectiveManagedCode,
		ObjectiveFirmware, ObjectiveProtocolFormat, ObjectiveBinaryAudit,
		ObjectivePatchDiff, ObjectiveMalwareDefense, ObjectiveForensics,
		ObjectiveCTF, ObjectiveCompatibility:
	default:
		out.Objective = ObjectiveSoftwareRE
	}
	if strings.TrimSpace(out.ReportTemplate) == "" {
		out.ReportTemplate = DefaultTemplateForObjective(out.Objective)
	}
	if out.Objective == ObjectiveMalwareDefense {
		out.IncludeIOCs = true
	}
	switch strings.ToLower(strings.TrimSpace(out.NetworkPolicy)) {
	case "restricted":
		out.NetworkPolicy = "restricted"
	case "offline":
		out.NetworkPolicy = "offline"
	default:
		// Malware analysis tasks default to "restricted" (passive non-executing Stage-N
		// retrieval into ARTEX_EXTRACT_DIR + read-only TI/OSINT, while keeping 100%
		// static/no-execution guards active). Other RE objectives stay "offline" by default.
		if out.Objective == ObjectiveMalwareDefense || out.ReportTemplate == TemplateMalwareReport {
			out.NetworkPolicy = "restricted"
		} else {
			out.NetworkPolicy = "offline"
		}
	}
	if strings.TrimSpace(out.PreferredProvider) == "" {
		out.PreferredProvider = "go-native"
	}
	return out
}

// DefaultTemplateForObjective maps an RE objective to its default report template.
func DefaultTemplateForObjective(objective string) string {
	switch objective {
	case ObjectiveFirmware:
		return TemplateFirmware
	case ObjectiveProtocolFormat:
		return TemplateProtocolSpec
	case ObjectiveBinaryAudit:
		return TemplateBinaryAudit
	case ObjectivePatchDiff:
		return TemplatePatchDiff
	case ObjectiveMalwareDefense:
		return TemplateMalwareReport
	case ObjectiveForensics, ObjectiveCTF:
		return TemplateAnalysisNotes
	default:
		return TemplateProgramDoc
	}
}

// ParseProfile unmarshals JSONB profile payloads safely with defaults.
func ParseProfile(raw []byte) Profile {
	var p Profile
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &p)
	}
	return p.Normalized()
}

// AddressKind distinguishes virtual addresses, relative virtual addresses, and
// raw file offsets (Proposal §8: VA, RVA, and file offset must never be conflated).
type AddressKind string

const (
	AddrVA         AddressKind = "va"
	AddrRVA        AddressKind = "rva"
	AddrFileOffset AddressKind = "file_offset"
)

// EpistemicState separates raw observations, working hypotheses, and verified
// conclusions (Proposal §§1, 7, 8).
const (
	StateObservation = "observation"
	StateHypothesis  = "hypothesis"
	StateVerified    = "verified"
)

// Confidence levels aligned with ARTEX exploration facts and REA Evidence.
const (
	ConfidenceObserved = "observed"
	ConfidenceDerived  = "derived"
	ConfidenceInferred = "inferred"
)

// Authority describes the evidentiary source of an RE record.
const (
	AuthorityArtifact       = "shipped-artifact"
	AuthorityStaticProvider = "static-provider"
	AuthoritySandboxImport  = "sandbox-import"
	AuthorityAnalyst        = "analyst"
	AuthorityAgentInference = "agent-inference"
)

// Hashes groups cryptographic and structural digests for an artifact.
type Hashes struct {
	MD5     string `json:"md5,omitempty"`
	SHA1    string `json:"sha1,omitempty"`
	SHA256  string `json:"sha256"`
	ImpHash string `json:"imphash,omitempty"`
	BuildID string `json:"build_id,omitempty"`
}

// SectionInfo describes one PE/ELF/Mach-O section with explicit VA, RVA, and FileOffset.
type SectionInfo struct {
	Name        string   `json:"name"`
	VA          *uint64  `json:"va,omitempty"`
	RVA         *uint64  `json:"rva,omitempty"`
	VirtualSize uint64   `json:"virtual_size"`
	FileOffset  uint64   `json:"file_offset"`
	RawSize     uint64   `json:"raw_size"`
	Permissions string   `json:"permissions,omitempty"` // e.g. "r-x", "rw-", "r--"
	Entropy     float64  `json:"entropy"`
	Compressed  bool     `json:"compressed,omitempty"`
	Anomalies   []string `json:"anomalies,omitempty"`
}

// SegmentInfo describes an ELF PT_LOAD or Mach-O LC_SEGMENT mapping.
type SegmentInfo struct {
	Name        string `json:"name,omitempty"`
	Type        string `json:"type"`
	VA          uint64 `json:"va"`
	MemSize     uint64 `json:"mem_size"`
	FileOffset  uint64 `json:"file_offset"`
	FileSize    uint64 `json:"file_size"`
	Permissions string `json:"permissions,omitempty"`
}

// ImportEntry represents one imported library symbol or ordinal.
type ImportEntry struct {
	Library string  `json:"library"`
	Name    string  `json:"name"`
	Ordinal int     `json:"ordinal,omitempty"`
	Delay   bool    `json:"delay,omitempty"`
	IAT_RVA *uint64 `json:"iat_rva,omitempty"`
}

// ExportEntry represents one exported function or data symbol.
type ExportEntry struct {
	Name      string  `json:"name"`
	Ordinal   int     `json:"ordinal,omitempty"`
	RVA       *uint64 `json:"rva,omitempty"`
	VA        *uint64 `json:"va,omitempty"`
	Forwarded string  `json:"forwarded,omitempty"`
}

// HardeningInfo summarizes observed binary security mitigations without overclaiming enforcement.
type HardeningInfo struct {
	PIEOrASLR        string   `json:"pie_or_aslr"`     // "enabled" | "disabled" | "unknown"
	HighEntropyVA    string   `json:"high_entropy_va"` // "enabled" | "disabled" | "n/a"
	NXOrDEP          string   `json:"nx_or_dep"`       // "enabled" | "disabled" | "unknown"
	RELRO            string   `json:"relro,omitempty"` // "full" | "partial" | "none" | "n/a"
	StackCanary      string   `json:"stack_canary"`    // "detected" | "not_observed" | "unknown"
	ControlFlowGuard string   `json:"cfg,omitempty"`   // "enabled" | "disabled" | "n/a"
	Stripped         bool     `json:"stripped"`
	CodeSigned       string   `json:"code_signed"` // "present" | "absent" | "unknown" (presence only, not chain validity)
	Notes            []string `json:"notes,omitempty"`
}

// GoModuleDep represents a Go module dependency embedded in buildinfo.
type GoModuleDep struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Sum     string `json:"sum,omitempty"`
}

// GoBuildMetadata captures Go compiler and module metadata recovered statically.
type GoBuildMetadata struct {
	GoVersion    string            `json:"go_version"`
	MainPath     string            `json:"main_path,omitempty"`
	MainVersion  string            `json:"main_version,omitempty"`
	Dependencies []GoModuleDep     `json:"dependencies,omitempty"`
	Settings     map[string]string `json:"settings,omitempty"`
}

// RustCrate represents a crate recovered from .dep-v0 cargo-auditable metadata.
type RustCrate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Kind    string `json:"kind,omitempty"`
	Root    bool   `json:"root,omitempty"`
}

// RustMetadata captures Rust cargo-auditable crates and inferred rustc commit hashes.
type RustMetadata struct {
	Crates      []RustCrate `json:"crates,omitempty"`
	RustcHashes []string    `json:"rustc_hashes,omitempty"`
}

// DotNetMetadata captures ECMA-335 CLI header & metadata stream details for managed PEs.
type DotNetMetadata struct {
	RuntimeVersion  string   `json:"runtime_version"`
	MetadataVersion string   `json:"metadata_version,omitempty"`
	Flags           uint32   `json:"flags"`
	EntryPointToken uint32   `json:"entry_point_token,omitempty"`
	Streams         []string `json:"streams,omitempty"`
	TypeNames       []string `json:"type_names,omitempty"`
	AssemblyRefs    []string `json:"assembly_refs,omitempty"`
}

// ArchiveEntry summarizes one bounded member of a container/package/firmware archive.
type ArchiveEntry struct {
	Path             string `json:"path"`
	UncompressedSize uint64 `json:"uncompressed_size"`
	CompressedSize   uint64 `json:"compressed_size,omitempty"`
	FormatHint       string `json:"format_hint,omitempty"`
}

// FirmwareHeaderInfo captures structured header metadata for common firmware images.
type FirmwareHeaderInfo struct {
	Kind        string            `json:"kind"`
	LoadAddress *uint64           `json:"load_address,omitempty"`
	EntryPoint  *uint64           `json:"entry_point,omitempty"`
	DataSize    uint64            `json:"data_size,omitempty"`
	Fields      map[string]string `json:"fields,omitempty"`
}

// ArtifactMetadata holds the structured static inspection output stored in JSONB.
type ArtifactMetadata struct {
	Category         string              `json:"category"` // executable | library | managed | package | firmware | data | raw
	Subtype          string              `json:"subtype,omitempty"`
	EmbeddedRuntimes []string            `json:"embedded_runtimes,omitempty"`
	ImageBase        *uint64             `json:"image_base,omitempty"`
	EntryPointVA     *uint64             `json:"entry_point_va,omitempty"`
	EntryPointRVA    *uint64             `json:"entry_point_rva,omitempty"`
	EntryPointOffset *uint64             `json:"entry_point_offset,omitempty"`
	AddressMode      string              `json:"address_mode,omitempty"` // linked-va | rva+imagebase | section-offset | file-offset-only
	Interpreter      string              `json:"interpreter,omitempty"`
	PDBPath          string              `json:"pdb_path,omitempty"`
	Entropy          float64             `json:"entropy"`
	HighEntropySpans []EntropySpan       `json:"high_entropy_spans,omitempty"`
	Hardening        *HardeningInfo      `json:"hardening,omitempty"`
	Sections         []SectionInfo       `json:"sections,omitempty"`
	Segments         []SegmentInfo       `json:"segments,omitempty"`
	Imports          []ImportEntry       `json:"imports,omitempty"`
	Exports          []ExportEntry       `json:"exports,omitempty"`
	Libraries        []string            `json:"libraries,omitempty"`
	DWARFUnits       []string            `json:"dwarf_units,omitempty"`
	GoBuild          *GoBuildMetadata    `json:"go_build,omitempty"`
	RustBuild        *RustMetadata       `json:"rust_build,omitempty"`
	DotNet           *DotNetMetadata     `json:"dotnet,omitempty"`
	APK              *APKMetadata        `json:"apk,omitempty"`
	ArchiveEntries   []ArchiveEntry      `json:"archive_entries,omitempty"`
	Firmware         *FirmwareHeaderInfo `json:"firmware,omitempty"`
	Anomalies        []string            `json:"anomalies,omitempty"`
	Limitations      []string            `json:"limitations,omitempty"`
}

// Artifact is a content-addressed binary, library, package, or firmware image.
type Artifact struct {
	ID             int64            `json:"id"`
	ArtifactKey    string           `json:"artifact_key"` // deterministic "art_<sha256>"
	SHA256         string           `json:"sha256"`
	Size           int64            `json:"size"`
	Filename       string           `json:"filename"`
	Format         string           `json:"format"`
	Arch           string           `json:"arch"`
	Endianness     string           `json:"endianness"`
	Bits           int              `json:"bits"`
	Hashes         Hashes           `json:"hashes"`
	Metadata       ArtifactMetadata `json:"metadata"`
	CompanyID      *int64           `json:"company_id,omitempty"`
	Role           string           `json:"role,omitempty"`       // populated on task-scoped queries
	Provenance     string           `json:"provenance,omitempty"` // populated on task-scoped queries
	ParentArtifact *int64           `json:"parent_artifact_id,omitempty"`
	CreatedAt      time.Time        `json:"created_at"`
}

// AnalysisRecord tracks provenance of one static analysis or sandbox-import pass.
type AnalysisRecord struct {
	ID              int64          `json:"id"`
	TaskID          int64          `json:"task_id,omitempty"`
	ArtifactID      int64          `json:"artifact_id"`
	Provider        string         `json:"provider"`
	ProviderVersion string         `json:"provider_version,omitempty"`
	Analyst         string         `json:"analyst,omitempty"`
	SharingNotice   string         `json:"sharing_notice,omitempty"`
	Summary         map[string]any `json:"summary,omitempty"`
	Warnings        []string       `json:"warnings,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
}

// Symbol represents an extracted function, symbol, string, import/export, or unwind entry.
type Symbol struct {
	UnsyncedIDBOpsCount int `json:"unsynced_idb_ops_count,omitempty"` // Display only, never persisted.
	ID            int64          `json:"id"`
	ArtifactID    int64          `json:"artifact_id"`
	AnalysisID    *int64         `json:"analysis_id,omitempty"`
	Kind          string         `json:"kind"` // function | symbol | import | export | string | unwind_function | type
	OriginClass      string         `json:"origin_class,omitempty"`      // user | native_lib | dynamic_api
	LibraryOwner     string         `json:"library_owner,omitempty"`     // e.g. "wry", "tauri", "v8", "icu_69", "rust::std", "crt", "entry::main"
	OriginReason     string         `json:"origin_reason,omitempty"`     // e.g. "source_path_ref", "rtti_vtable", "linker_cluster", "flirt_lib", "entry_symbol"
	OriginConfidence string         `json:"origin_confidence,omitempty"` // observed | derived | inferred
	Role          string         `json:"role,omitempty"`
	AnalysisState string         `json:"analysis_state,omitempty"` // verified | active | decompiled | unexplored
	Annotated     bool           `json:"annotated,omitempty"`
	RenamedTo     string         `json:"renamed_to,omitempty"`
	HasPseudocode bool           `json:"has_pseudocode,omitempty"`
	HasDisasm     bool           `json:"has_disasm,omitempty"`
	Name          string         `json:"name"`
	DemangledName string         `json:"demangled_name,omitempty"`
	Section       string         `json:"section,omitempty"`
	VA            *uint64        `json:"va,omitempty"`
	RVA           *uint64        `json:"rva,omitempty"`
	FileOffset    *uint64        `json:"file_offset,omitempty"`
	Size          uint64         `json:"size,omitempty"`
	Pseudocode    string         `json:"pseudocode,omitempty"` // decompiler reconstruction, never original source
	Disasm        string         `json:"disasm,omitempty"`
	Signature     string         `json:"signature,omitempty"`
	Confidence    string         `json:"confidence,omitempty"` // observed | derived | inferred
	Source        string         `json:"source"`               // e.g. "go-native:symtab", "go-native:pdata-unwind", "ghidra:12.2"
	Attrs         map[string]any `json:"attrs,omitempty"`
}

// SymbolListOptions controls filtering and sorting in the Functions & Symbols catalog.
type SymbolListOptions struct {
	Kind     string
	Category string // all | analyzed | user | native_lib | dynamic_api | decompiled
	Query    string
	Sort     string // priority | va | size | name
	ExactVA  *uint64
	Offset   int
	Limit    int
}

// SymbolCatalogCounts reports per-category totals for the Functions & Symbols filter bar.
type SymbolCatalogCounts struct {
	Total      int `json:"total"`
	Filtered   int `json:"filtered,omitempty"`
	Analyzed   int `json:"analyzed"`
	User       int `json:"user"`
	NativeLib  int `json:"native_lib"`
	DynamicAPI int `json:"dynamic_api"`
	Decompiled int `json:"decompiled"`
}

// Xref represents an observed or resolved cross-reference between addresses/symbols.
type Xref struct {
	ID           int64   `json:"id"`
	ArtifactID   int64   `json:"artifact_id"`
	AnalysisID   *int64  `json:"analysis_id,omitempty"`
	FromSymbolID *int64  `json:"from_symbol_id,omitempty"`
	FromSymbol   string  `json:"from_symbol,omitempty"`
	FromVA       *uint64 `json:"from_va,omitempty"`
	FromOrigin     string  `json:"from_origin,omitempty"`     // user | native_lib | dynamic_api
	FromOwner      string  `json:"from_owner,omitempty"`      // e.g. "wry", "tauri", "v8"
	FromReason     string  `json:"from_reason,omitempty"`     // e.g. "source_path_ref", "linker_cluster"
	FromConfidence string  `json:"from_confidence,omitempty"` // observed | derived | inferred
	ToSymbolID     *int64  `json:"to_symbol_id,omitempty"`
	ToSymbol       string  `json:"to_symbol,omitempty"`
	ToVA           *uint64 `json:"to_va,omitempty"`
	ToOrigin       string  `json:"to_origin,omitempty"`     // user | native_lib | dynamic_api
	ToOwner        string  `json:"to_owner,omitempty"`      // e.g. "wry", "tauri", "v8"
	ToReason       string  `json:"to_reason,omitempty"`     // e.g. "source_path_ref", "linker_cluster"
	ToConfidence   string  `json:"to_confidence,omitempty"` // observed | derived | inferred
	Kind         string  `json:"kind"`       // call | jump | data_read | data_write | string_ref | import_ref | indirect_unresolved
	Resolution   string  `json:"resolution"` // observed | inferred | unresolved
	Source       string  `json:"source"`
}

// Annotation stores analyst or verified agent renames, labels, comments, and epistemic status.
type Annotation struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	ArtifactID  int64     `json:"artifact_id"`
	SymbolID    *int64    `json:"symbol_id,omitempty"`
	VA          *uint64   `json:"va,omitempty"`
	RVA         *uint64   `json:"rva,omitempty"`
	FileOffset  *uint64   `json:"file_offset,omitempty"`
	RenamedTo   string    `json:"renamed_to,omitempty"`
	Label       string    `json:"label,omitempty"`
	Comment     string    `json:"comment"`
	Status      string    `json:"status"` // observation | hypothesis | verified
	EvidenceRef string    `json:"evidence_ref,omitempty"`
	Author      string    `json:"author"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// FindingArtifactBinding binds a standalone ARTEX finding to immutable artifact
// coordinates and byte/disasm/pseudocode excerpts (analogous to FindingTrafficBinding).
type FindingArtifactBinding struct {
	ID          int64   `json:"id"`
	FindingID   int64   `json:"finding_id"`
	ArtifactID  int64   `json:"artifact_id"`
	ArtifactSHA string  `json:"artifact_sha256,omitempty"`
	Filename    string  `json:"filename,omitempty"`
	Role        string  `json:"role"` // proof | supporting | unpatched_baseline | patched_target
	SymbolName  string  `json:"symbol_name,omitempty"`
	VA          *uint64 `json:"va,omitempty"`
	RVA         *uint64 `json:"rva,omitempty"`
	FileOffset  *uint64 `json:"file_offset,omitempty"`
	ByteLen     int     `json:"byte_len,omitempty"`
	Excerpt     string  `json:"excerpt,omitempty"`
	Provider    string  `json:"provider,omitempty"`
	Note        string  `json:"note,omitempty"`
	Position    int     `json:"position"`
}

// TopologyRefItem links a binary topology node back to an AI exploration intent,
// confirmed fact, standalone finding, or analyst/agent annotation.
type TopologyRefItem struct {
	ID      int64  `json:"id"`
	Kind    string `json:"kind"` // intent | fact | finding | annotation
	State   string `json:"state,omitempty"`
	Summary string `json:"summary"`
}

// TopologyNode represents one structural entity in the RE Binary Topology graph:
// an artifact/stage, entry point, function, external OS/library API, or key string.
// Exploration findings are attached as lightweight metadata (`FindingCount` + `Refs`)
// rather than synthetic graph nodes so Binary Topology stays a pure program map.
type TopologyNode struct {
	Key           string            `json:"key"`
	Kind          string            `json:"kind"`                    // artifact | entry | function | api | string
	OriginClass   string            `json:"origin_class,omitempty"`  // user | native_lib | dynamic_api | artifact | string
	LibraryOwner  string            `json:"library_owner,omitempty"` // e.g. "wry", "tauri", "v8", "icu_69"
	OriginReason  string            `json:"origin_reason,omitempty"`
	Label         string            `json:"label"`
	Subtitle      string            `json:"subtitle,omitempty"`
	Role          string            `json:"role,omitempty"`
	Summary       string            `json:"summary,omitempty"`
	AnalysisState string            `json:"analysis_state"` // verified | active | decompiled | unexplored
	Annotated     bool              `json:"annotated,omitempty"`
	FindingCount  int               `json:"finding_count,omitempty"`
	ArtifactID    int64             `json:"artifact_id,omitempty"`
	SymbolID      int64             `json:"symbol_id,omitempty"`
	VA            *uint64           `json:"va,omitempty"`
	RVA           *uint64           `json:"rva,omitempty"`
	FileOffset    *uint64           `json:"file_offset,omitempty"`
	Size          uint64            `json:"size,omitempty"`
	Section       string            `json:"section,omitempty"`
	HasPseudocode bool              `json:"has_pseudocode,omitempty"`
	HasDisasm     bool              `json:"has_disasm,omitempty"`
	APIs          []string          `json:"apis,omitempty"`
	ResolvedAPIs  []string          `json:"resolved_apis,omitempty"`
	Strings       []string          `json:"strings,omitempty"`
	InDegree      int               `json:"in_degree,omitempty"`
	OutDegree     int               `json:"out_degree,omitempty"`
	Refs          []TopologyRefItem `json:"refs,omitempty"`
}

// TopologyEdge represents a directed structural vector between two RE binary entities.
type TopologyEdge struct {
	Src          string `json:"src"`
	Dst          string `json:"dst"`
	Kind         string `json:"kind"` // unpacks | entry | calls | callback | calls_api | refs_string
	Label        string `json:"label,omitempty"`
	AnalyzedFlow bool   `json:"analyzed_flow,omitempty"`
}

// TopologyStats summarizes analysis coverage across the selected artifact & task.
type TopologyStats struct {
	TotalArtifacts      int `json:"total_artifacts"`
	AnalyzedBinaries    int `json:"analyzed_binaries,omitempty"`
	ExpandedBinaries    int `json:"expanded_binaries,omitempty"`
	TotalFunctions      int `json:"total_functions"`
	DecompiledFunctions int `json:"decompiled_functions"`
	VerifiedNodes       int `json:"verified_nodes"`
	ActiveNodes         int `json:"active_nodes"`
	TotalXrefs          int `json:"total_xrefs"`
	VisibleNodes        int `json:"visible_nodes"`
	VisibleEdges        int `json:"visible_edges"`
}

// BinaryTopology is the full payload returned by GET /api/tasks/{id}/re/topology.
type BinaryTopology struct {
	ArtifactID int64          `json:"artifact_id"`
	FocusVA    *uint64        `json:"focus_va,omitempty"`
	Stats      TopologyStats  `json:"stats"`
	Nodes      []TopologyNode `json:"nodes"`
	Edges      []TopologyEdge `json:"edges"`
}

// IDBOp represents one recorded, reversible IDA database mutation or byte patch.
type IDBOp struct {
	ID            int64     `json:"id"`
	TaskID        int64     `json:"task_id"`
	ArtifactID    int64     `json:"artifact_id"`
	OpKind        string    `json:"op_kind"` // rename_symbol | rename_lvar | retype_symbol | retype_lvar | set_comment | patch_bytes | undefine | make_code | make_func | make_data | make_offset | make_string | define_type | set_num_format
	VA            uint64    `json:"va"`
	FuncVA        *uint64   `json:"func_va,omitempty"`
	SymbolID      *int64    `json:"symbol_id,omitempty"`
	TargetName    string    `json:"target_name,omitempty"`
	OldValue      string    `json:"old_value,omitempty"`
	NewValue      string    `json:"new_value,omitempty"`
	OriginalBytes string    `json:"original_bytes,omitempty"`
	PatchedBytes  string    `json:"patched_bytes,omitempty"`
	ByteLen       int       `json:"byte_len,omitempty"`
	SyncedToIDB   bool      `json:"synced_to_idb"`
	Reverted      bool      `json:"reverted"`
	Author        string    `json:"author"`
	Note          string    `json:"note,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// IDBOpInput is one mutation command sent by the web IDE or an AI agent.
type IDBOpInput struct {
	OpKind     string `json:"op_kind"`
	VA         string `json:"va"`
	FuncVA     string `json:"func_va,omitempty"`
	SymbolID   int64  `json:"symbol_id,omitempty"`
	TargetName string `json:"target_name,omitempty"` // e.g. Hex-Rays local var name ("v33")
	NewValue   string `json:"new_value,omitempty"`   // new name, C type declaration, or comment
	HexBytes   string `json:"hex_bytes,omitempty"`   // for patch_bytes (e.g. "90 90" or "74 33")
	Size       int    `json:"size,omitempty"`        // for undefine byte count (default 1)
	Note       string `json:"note,omitempty"`
}

// IDBMutateResponse returns persisted ops, honest IDB sync status, and refreshed symbol state.
// SyncedToIDB is true only when the .i64 saved AND every op succeeded AND refreshed symbols persisted.
type IDBMutateResponse struct {
	Ops           []IDBOp   `json:"ops"`
	LedgerUpdated bool      `json:"ledger_updated,omitempty"`
	SyncedToIDB   bool      `json:"synced_to_idb"`
	SyncedCount   int       `json:"synced_count"`
	TotalCount    int       `json:"total_count"`
	BackendMode   string    `json:"backend_mode,omitempty"`
	ElapsedMs     int64     `json:"elapsed_ms,omitempty"`
	ActivityID    int64     `json:"activity_id,omitempty"`
	IDBWarning    string    `json:"idb_warning,omitempty"`
	Warnings      []string  `json:"warnings,omitempty"`
	Symbols       []*Symbol `json:"symbols,omitempty"`
	LinearWindow  string    `json:"linear_window,omitempty"`
}

// SkippedPatchOp describes a patch_bytes operation that could not be mapped onto
// the file-backed artifact bytes during patched binary export.
type SkippedPatchOp struct {
	OpID   int64  `json:"op_id"`
	VA     uint64 `json:"va"`
	VAHex  string `json:"va_hex"`
	Reason string `json:"reason"`
}

// LinearSegmentInfo describes one mapped binary section for quick navigation in IDA View-A.
type LinearSegmentInfo struct {
	Name        string `json:"name"`
	Permissions string `json:"permissions,omitempty"`
	StartVA     uint64 `json:"start_va"`
	EndVA       uint64 `json:"end_va"`
	Size        uint64 `json:"size"`
	Executable  bool   `json:"executable"`
}

// LinearViewResponse returns a slice of whole-program IDA View-A linear disassembly/data.
type LinearViewResponse struct {
	ArtifactID    int64               `json:"artifact_id"`
	Section       string              `json:"section"`
	StartVA       uint64              `json:"start_va"`
	EndVA         uint64              `json:"end_va"`
	FocusVA       uint64              `json:"focus_va"`
	PrevVA        *uint64             `json:"prev_va,omitempty"`
	NextVA        *uint64             `json:"next_va,omitempty"`
	HasIDB        bool                `json:"has_idb"`
	ActivePatches int                 `json:"active_patches"`
	BytesRead     int64               `json:"bytes_read,omitempty"`
	Segments      []LinearSegmentInfo `json:"segments"`
	Listing       string              `json:"listing"`
}
