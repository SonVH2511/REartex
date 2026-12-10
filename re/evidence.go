// Adapted in part from Reverse Engineer Anything (MIT License, Copyright (c) 2026 morluto):
// src/domain/canonicalDigest.ts, src/domain/evidenceValidation.ts,
// src/domain/evidenceBundle.ts.

package re

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Epistemic tiers for classifying exploration facts in RE reports and validators.
const (
	FactTierVerified         = "verified_observation"
	FactTierExternalReported = "external_reported_observation"
	FactTierInference        = "inference_or_unverified"
	FactTierUnprovenanced    = "missing_provenance"
)

// Execution-origin values distinguishing backend-executed tool runs from
// caller-submitted external-brain activity records.
const (
	ExecOriginBackend  = "backend_executed"
	ExecOriginExternal = "external_reported"
	ExecOriginOperator = "operator"
)

// TraceableEvidenceRef is a parsed, system-lookupable evidence reference used to
// promote an RE annotation or conclusion to status="verified".
// A bare coordinate (VA/RVA/file_offset) locates code/data ("where"), whereas a
// TraceableEvidenceRef identifies the recorded artifact of proof ("why").
type TraceableEvidenceRef struct {
	Kind string `json:"kind"` // fact | activity | analysis | finding | binding | evidence_id
	ID   int64  `json:"id,omitempty"`
	Raw  string `json:"raw"`
}

// ParseTraceableEvidenceRefs parses one or more comma/semicolon-separated
// traceable evidence references (e.g. "fact:42", "activity:18", "analysis:3",
// "finding:7", or "binding:5") that can be looked up and verified in storage.
// Bare coordinates such as "0x5cba30" or free-form prose are rejected.
func ParseTraceableEvidenceRefs(raw string) ([]TraceableEvidenceRef, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("evidence_ref is required when status=\"verified\" (cite a traceable record such as fact:<id>, activity:<id>, analysis:<id>, finding:<id>, or binding:<id>; keep status=\"hypothesis\" or \"observation\" for unverified notes)")
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ';'
	})
	refs := make([]TraceableEvidenceRef, 0, len(parts))
	for _, part := range parts {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		colon := strings.IndexByte(tok, ':')
		if colon <= 0 || colon == len(tok)-1 {
			return nil, fmt.Errorf("evidence_ref %q is not a traceable record reference (a bare VA/offset locates code but does not prove a conclusion; use fact:<id>, activity:<id>, analysis:<id>, finding:<id>, or binding:<id>)", tok)
		}
		kind := strings.ToLower(strings.TrimSpace(tok[:colon]))
		val := strings.TrimSpace(tok[colon+1:])
		val = strings.TrimPrefix(val, "#")
		switch kind {
		case "fact", "activity", "analysis", "finding", "binding":
			id, err := strconv.ParseInt(val, 10, 64)
			if err != nil || id <= 0 {
				return nil, fmt.Errorf("evidence_ref %q must have a positive numeric ID (e.g. %s:42)", tok, kind)
			}
			refs = append(refs, TraceableEvidenceRef{Kind: kind, ID: id, Raw: fmt.Sprintf("%s:%d", kind, id)})
		default:
			return nil, fmt.Errorf("unsupported evidence_ref kind %q in %q (supported: fact:<id>, activity:<id>, analysis:<id>, finding:<id>, binding:<id>)", kind, tok)
		}
	}
	if len(refs) == 0 {
		return nil, errors.New("evidence_ref must contain at least one traceable reference (fact:<id>, activity:<id>, analysis:<id>, finding:<id>, or binding:<id>)")
	}
	return refs, nil
}

// FactClassification summarizes the epistemic provenance of a stored exploration
// fact payload without fabricating missing metadata.
type FactClassification struct {
	Tier                 string // FactTierVerified | FactTierExternalReported | FactTierInference | FactTierUnprovenanced
	FactType             string // observation | math_model | dead_end | hypothesis | milestone (or "")
	Summary              string
	Confidence           string // exact stored value, or "" when absent
	Source               string // exact stored value, or "" when absent
	Provenance           string // exact stored value, or "" when absent
	ExecutionOrigin      string // backend_executed | external_reported | operator (or "")
	ActivityIsError      bool   // true when the backing tool_result activity failed or timed out
	ProvenanceNote       string
	ProvenanceActivityID int64
	ProvenanceTrafficID  string
	Evidence             string
}

// ClassifyFactPayload inspects a fact node's JSON payload and classifies it into
// verified_observation, external_reported_observation, inference_or_unverified,
// or missing_provenance using the same epistemic bar as prove_goal (never defaulting
// missing fields to observed/tool_output).
func ClassifyFactPayload(payload []byte) FactClassification {
	var p struct {
		FactType             string `json:"fact_type"`
		Summary              string `json:"summary"`
		Confidence           string `json:"confidence"`
		Source               string `json:"source"`
		Provenance           string `json:"provenance"`
		ExecutionOrigin      string `json:"execution_origin"`
		ActivityIsError      bool   `json:"activity_is_error"`
		ProvenanceNote       string `json:"provenance_note"`
		ProvenanceActivityID int64  `json:"provenance_activity_id"`
		ProvenanceTrafficID  string `json:"provenance_traffic_id"`
		Evidence             string `json:"evidence"`
	}
	_ = json.Unmarshal(payload, &p)

	fc := FactClassification{
		FactType:             strings.ToLower(strings.TrimSpace(p.FactType)),
		Summary:              strings.TrimSpace(p.Summary),
		Confidence:           strings.ToLower(strings.TrimSpace(p.Confidence)),
		Source:               strings.ToLower(strings.TrimSpace(p.Source)),
		Provenance:           strings.ToLower(strings.TrimSpace(p.Provenance)),
		ExecutionOrigin:      strings.ToLower(strings.TrimSpace(p.ExecutionOrigin)),
		ActivityIsError:      p.ActivityIsError,
		ProvenanceNote:       strings.TrimSpace(p.ProvenanceNote),
		ProvenanceActivityID: p.ProvenanceActivityID,
		ProvenanceTrafficID:  strings.TrimSpace(p.ProvenanceTrafficID),
		Evidence:             strings.TrimSpace(p.Evidence),
	}

	// Explicit non-authoritative or inferred signals always land in inference/unverified
	// rather than being mistaken for legacy missing-provenance data.
	if fc.Confidence == ConfidenceInferred ||
		fc.Provenance == "unverified" ||
		fc.Provenance == "captured_traffic" ||
		fc.Source == "inference" ||
		fc.Source == "target_response" ||
		fc.Source == "third_party_intel" {
		fc.Tier = FactTierInference
		return fc
	}

	// Missing metadata (legacy or incomplete rows) keeps missing_provenance and
	// renders unknown labels rather than silently upgrading to observed/tool_output.
	if fc.Confidence == "" || fc.Source == "" || fc.Provenance == "" {
		fc.Tier = FactTierUnprovenanced
		return fc
	}

	// External-worker self-reported activity observations stay explicitly distinct
	// from backend-executed verified tool runs so consumers can audit claim origin.
	if fc.Confidence == ConfidenceObserved &&
		fc.Source == "tool_output" &&
		(fc.Provenance == "external_reported_activity" || fc.ExecutionOrigin == ExecOriginExternal) {
		fc.Tier = FactTierExternalReported
		if fc.ExecutionOrigin == "" {
			fc.ExecutionOrigin = ExecOriginExternal
		}
		return fc
	}

	// Only explicitly observed facts from authoritative sources backed by server-recorded
	// backend activity or explicit operator input qualify as verified observations.
	if fc.Confidence == ConfidenceObserved &&
		(fc.Source == "tool_output" || fc.Source == "operator_input") &&
		(fc.Provenance == "recorded_activity" ||
			fc.Provenance == "verified_activity" ||
			fc.Provenance == "operator_input" ||
			fc.Provenance == "operator") {
		fc.Tier = FactTierVerified
		if fc.ExecutionOrigin == "" {
			if fc.Source == "operator_input" {
				fc.ExecutionOrigin = ExecOriginOperator
			} else {
				fc.ExecutionOrigin = ExecOriginBackend
			}
		}
		return fc
	}

	fc.Tier = FactTierInference
	return fc
}

// ArtifactKey returns the deterministic content-addressed identifier for sha256Hex.
func ArtifactKey(sha256Hex string) string {
	return "art_" + strings.ToLower(strings.TrimSpace(sha256Hex))
}

// CanonicalEvidenceID computes a deterministic domain-separated SHA-256 ID
// ("ev_<64hex>") over a JSON-serializable payload (Go encoding/json sorts map keys).
func CanonicalEvidenceID(domainTag string, payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("artex:re:" + domainTag + "\x00"))
	h.Write(raw)
	return "ev_" + hex.EncodeToString(h.Sum(nil)), nil
}

// ConclusionCheckRequest validates whether an RE claim meets ARTEX's epistemic bar
// to transition from "hypothesis" to "verified" conclusion (Proposal §§1, 7, 8).
type ConclusionCheckRequest struct {
	Claim                   string   `json:"claim"`
	Status                  string   `json:"status"`     // observation | hypothesis | verified
	Confidence              string   `json:"confidence"` // observed | derived | inferred
	ArtifactSHA256          string   `json:"artifact_sha256,omitempty"`
	HasCoordinateAnchor     bool     `json:"has_coordinate_anchor"` // VA, RVA, FileOffset, or SymbolID supplied
	SupportingRefs          []string `json:"supporting_refs,omitempty"`
	ContradictingRefs       []string `json:"contradicting_refs,omitempty"`
	BasedSolelyOnPseudocode bool     `json:"based_solely_on_pseudocode,omitempty"`
}

// ValidateEpistemicRecord enforces RE anti-hallucination and verification rules:
//  1. Status must be observation, hypothesis, or verified.
//  2. A "verified" conclusion cannot have unresolved contradicting evidence.
//  3. A "verified" conclusion cannot rest on "inferred" confidence alone or
//     unverified decompiler pseudocode without coordinate/artifact grounding.
func ValidateEpistemicRecord(req ConclusionCheckRequest) error {
	if strings.TrimSpace(req.Claim) == "" {
		return errors.New("claim/comment must not be empty")
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	switch status {
	case StateObservation, StateHypothesis, StateVerified:
	case "":
		status = StateObservation
	default:
		return fmt.Errorf("invalid epistemic status %q (must be observation, hypothesis, or verified)", req.Status)
	}

	if status != StateVerified {
		return nil
	}

	if len(req.ContradictingRefs) > 0 {
		return errors.New("cannot mark conclusion as verified while contradicting_refs remain unresolved; keep status as hypothesis or document how the contradiction was falsified")
	}
	conf := strings.ToLower(strings.TrimSpace(req.Confidence))
	if conf == "" || conf == ConfidenceInferred {
		return errors.New("cannot mark conclusion as verified without observed/derived confidence; corroborate with recorded tool output, disassembly, bytes, or cross-references first")
	}
	if req.BasedSolelyOnPseudocode {
		return errors.New("decompiler pseudocode is a reconstruction and cannot be the sole proof of a verified conclusion; corroborate against disassembly, raw bytes, or cross-references")
	}
	if len(req.SupportingRefs) == 0 {
		return errors.New("verified conclusion requires at least one traceable supporting_ref (a coordinate anchor answers where, not why the claim is verified; keep status=\"hypothesis\" or \"observation\" until backed by a traceable record)")
	}
	return nil
}

// ValidateAnnotation checks an analyst or agent annotation before persistence.
// Ordinary notes (status="observation" or "hypothesis") stay lightweight and
// only require artifact_id + comment/renamed_to/label. Promoting an annotation
// to status="verified" requires a traceable evidence_ref (fact:<id>, activity:<id>,
// analysis:<id>, finding:<id>, binding:<id>, or ev_<64hex>); a bare VA/RVA/offset
// locates code but does not prove an analytical claim.
func ValidateAnnotation(a Annotation) error {
	if a.ArtifactID <= 0 {
		return errors.New("artifact_id is required")
	}
	if strings.TrimSpace(a.Comment) == "" && strings.TrimSpace(a.RenamedTo) == "" && strings.TrimSpace(a.Label) == "" {
		return errors.New("annotation must specify at least one of comment, renamed_to, or label")
	}
	hasCoord := a.SymbolID != nil || a.VA != nil || a.RVA != nil || a.FileOffset != nil
	status := strings.ToLower(strings.TrimSpace(a.Status))
	if status == "" {
		status = StateObservation
	}

	var refs []string
	conf := ConfidenceObserved
	switch status {
	case StateHypothesis:
		conf = ConfidenceInferred
	case StateObservation:
		conf = ConfidenceObserved
	case StateVerified:
		parsed, err := ParseTraceableEvidenceRefs(a.EvidenceRef)
		if err != nil {
			return err
		}
		refs = make([]string, len(parsed))
		for i, r := range parsed {
			refs[i] = r.Raw
		}
		conf = ConfidenceObserved
	}

	return ValidateEpistemicRecord(ConclusionCheckRequest{
		Claim:               firstNonEmpty(a.Comment, a.RenamedTo, a.Label),
		Status:              status,
		Confidence:          conf,
		HasCoordinateAnchor: hasCoord,
		SupportingRefs:      refs,
	})
}

// REGoalProofClass enumerates the verification standard required to close an
// RE goal with a fact node.
const (
	REGoalProofCheckerAccept  = "checker_accept"
	REGoalProofCaptureRecover = "capture_recovery"
	REGoalProofBehavior       = "behavior_explain"
)

// ClassifyREGoalProofClass determines the verification bar for an RE goal from
// its text and the task's RE profile.
func ClassifyREGoalProofClass(goalText string, profile Profile) string {
	gl := strings.ToLower(strings.TrimSpace(goalText))
	obj := profile.Normalized().Objective

	noChecker := containsAnySubstr(gl,
		"without checker", "without a checker", "without executable checker", "without an executable checker",
		"no checker", "no executable checker",
	)
	hasExplicitChecker := !noChecker && containsAnySubstr(gl, "checker", "crackme", "accepted input")

	// Reporting / dossier / PoC-screenshot goals (e.g. "PoC evidence captures", "Client Malware Report")
	// must NOT be misclassified as PCAP / stream capture-recovery goals.
	isReportOrDossierGoal := containsAnySubstr(gl,
		"malware dossier", "client report", "report (.docx", "bundle.zip",
		"infection flow", "flow diagram", "poc capture", "poc captures",
		"poc evidence", "screenshot capture", "jadx renames",
	)
	hasExplicitForensicCapture := containsAnySubstr(gl,
		"pcap", "packet capture", "network capture", "traffic capture",
		"usb capture", "hid capture", "trace capture", "keystroke capture",
		"memory dump", "recover plaintext",
	)
	if isReportOrDossierGoal && !hasExplicitChecker && !hasExplicitForensicCapture {
		return REGoalProofBehavior
	}

	// Explicit capture / dump / stream recovery (no executable checker)
	isCaptureText := hasExplicitForensicCapture || containsAnySubstr(gl,
		"packet", "stream", "dump",
		"decrypt payload", "extract payload",
	) || noChecker
	isCheckerText := !noChecker && (containsAnySubstr(gl,
		"checker", "crackme", "accepted input", "valid input", "valid key",
		"license", "serial", "keygen", "password", "pass the check", "accepts",
	) || containsAnyWord(gl, "flag", "flags"))
	if isCaptureText && !hasExplicitChecker {
		return REGoalProofCaptureRecover
	}
	if (obj == ObjectiveProtocolFormat || obj == ObjectiveForensics) && !hasExplicitChecker {
		return REGoalProofCaptureRecover
	}
	// Triage / architecture / binary-or-file-format / behavior sub-goals
	// (e.g. "Identify FlagApp.exe runtime/architecture and venom.paper file format and parsing flow.")
	// stay in behavior_explain even inside an ObjectiveCTF task as long as the goal
	// itself does not ask to recover/verify a flag, key, password, or checker acceptance.
	isTriageOrBehaviorText := containsAnySubstr(gl,
		"triage", "runtime", "architecture", "file format", "binary format",
		"entry point", "entrypoint", "parsing flow", "document behavior",
		"explain behavior", "control flow", "call graph", "identify compiler",
		"identify packer", "identify framework", "protocol format",
	)
	if isTriageOrBehaviorText && !isCheckerText && !hasExplicitChecker {
		return REGoalProofBehavior
	}
	if isCheckerText || (obj == ObjectiveCTF && !noChecker) {
		return REGoalProofCheckerAccept
	}
	return REGoalProofBehavior
}

// ValidateREFactForGoal checks whether an observed RE fact satisfies the proof
// criteria of goalText under profile. It prevents static resource strings or
// sub-routine-only ("routine-verified") matches from closing an executable
// checker goal, while allowing capture-recovery goals to close with concrete
// stream/offset + reproducible transform evidence even without a checker.
func ValidateREFactForGoal(goalText string, profile Profile, factPayload []byte, activityTool, activityDetail, reason string) error {
	fc := ClassifyFactPayload(factPayload)
	if fc.Tier == FactTierInference || fc.Tier == FactTierUnprovenanced {
		return fmt.Errorf("fact is classified as %s (confidence=%q, source=%q, provenance=%q)",
			fc.Tier, firstNonEmpty(fc.Confidence, "unknown"), firstNonEmpty(fc.Source, "unknown"), firstNonEmpty(fc.Provenance, "unknown"))
	}

	var extra struct {
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(factPayload, &extra)

	combined := strings.ToLower(strings.Join([]string{
		fc.Summary,
		extra.Detail,
		fc.Evidence,
		reason,
	}, "\n"))
	toolLower := strings.ToLower(strings.TrimSpace(activityTool))
	actLower := strings.ToLower(activityDetail)
	proofClass := ClassifyREGoalProofClass(goalText, profile)

	switch proofClass {
	case REGoalProofCheckerAccept:
		// 0. Unified provenance bar: checker acceptance MUST come from a successful
		//    backend-executed verification run, never from an error/timed-out run or
		//    an unverified external worker self-report.
		if fc.Tier == FactTierExternalReported || fc.ExecutionOrigin == ExecOriginExternal {
			return errors.New("RE checker goal cannot be closed from an external_reported self-claim; run verification via REartex backend (/re/solve or re_python_solve) so provenance is backend_executed")
		}
		if fc.ActivityIsError {
			return errors.New("RE checker goal cannot be closed from a failed or timed-out activity (activity_is_error=true); record a successful backend verification run")
		}
		// 1. Static string/byte inspection alone never proves final checker acceptance.
		if toolLower == "re_search_strings" || toolLower == "re_read_bytes" || toolLower == "re_list_symbols" || toolLower == "re_inspect_artifact" {
			return fmt.Errorf("RE checker goal cannot be closed solely from static inspection tool %q: finding a string in resources/rodata does not prove final checker acceptance", activityTool)
		}

		hasFinalChecker := containsAnySubstr(combined,
			"checker-verified", "checker_verified",
			"final checker", "full checker", "unmodified checker", "real checker",
			"end-to-end checker", "full-checker", "checker accepted", "checker accepts",
			"final_checker", "accept=1", "accepted=true", "returns 1 on",
		) || containsAnySubstr(actLower, "checker_verified", "final_checker", "accept=1", "accepted=true")

		hasNegControl := containsAnySubstr(combined,
			"negative control", "negative-control", "neg_ctrl", "neg-ctrl",
			"1-byte", "one-byte", "mutated", "mutation", "perturbed", "perturbation",
			"flipped", "rejected", "rejects", "reject=0", "neg=0", "control failed",
		) || containsAnySubstr(actLower, "neg_ctrl=0", "neg=0", "negative_control", "rejected")

		// 2. Routine-verified / partial sub-routine / candidate-only facts stay open until full checker verification.
		isPartialOnly := containsAnySubstr(combined,
			"routine-verified", "routine_verified", "sub-routine", "subroutine",
			"partial check", "partial stage", "candidate only", "decoy_check",
		)
		if isPartialOnly && !hasFinalChecker {
			return errors.New("RE checker goal requires unmodified final checker verification; this fact only records routine-verified / sub-routine evidence and cannot close the goal yet")
		}
		if !hasFinalChecker {
			return errors.New("RE checker goal requires observed evidence of unmodified final/full checker acceptance (not merely a static string, resource entry, or sub-routine match)")
		}
		if !hasNegControl {
			return errors.New("RE checker goal requires a targeted negative control confirming the checker actually rejects a perturbed input (preserving valid framing)")
		}
		return nil

	case REGoalProofCaptureRecover:
		if fc.ActivityIsError {
			return errors.New("RE capture-recovery goal cannot be closed from a failed or timed-out activity (activity_is_error=true)")
		}
		// Capture/dump recovery does NOT require an executable checker, but a
		// bare flag-like string without stream/offset + reproducible transform is rejected.
		hasLocationOrInput := containsAnySubstr(combined,
			"offset", "stream", "0x", "va ", "rva ", "packet", "frame", "chunk", "section", "capture", "artifact",
		) || containsAnySubstr(actLower, "offset=", "stream=", "0x")
		hasReproducibleTransform := containsAnySubstr(combined,
			"transform", "decode", "decrypt", "reproducible", "script", "xor", "aes", "rc4", "chacha",
			"brotli", "zlib", "gzip", "zstd", "lz", "base64", "crc", "checksum", "mac", "tag", "sha", "key=",
		) || toolLower == "re_python_solve" || containsAnySubstr(actLower, "crc", "checksum", "decode", "decrypt")
		if !hasLocationOrInput || !hasReproducibleTransform {
			return errors.New("RE capture-recovery goal requires stream/offset coordinates and a reproducible transform (plus independent integrity check such as tag/CRC/schema when present); a bare flag-like string alone is insufficient")
		}
		return nil

	default:
		// Behavior explanation / architecture documentation: already verified observed provenance.
		return nil
	}
}

func containsAnySubstr(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// containsAnyWord matches needles only on ASCII alphanumeric/underscore word boundaries
// so filenames like "FlagApp.exe" or register names like "rflags" do not falsely match "flag".
func containsAnyWord(haystack string, words ...string) bool {
	isWordChar := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	for _, w := range words {
		if w == "" {
			continue
		}
		start := 0
		for start <= len(haystack)-len(w) {
			idx := strings.Index(haystack[start:], w)
			if idx < 0 {
				break
			}
			pos := start + idx
			end := pos + len(w)
			leftOK := pos == 0 || !isWordChar(haystack[pos-1])
			rightOK := end == len(haystack) || !isWordChar(haystack[end])
			if leftOK && rightOK {
				return true
			}
			start = pos + 1
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nonEmptySlice(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{strings.TrimSpace(s)}
}
