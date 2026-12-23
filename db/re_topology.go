package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/re"
)

var (
	reHexCoordPattern    = regexp.MustCompile(`(?i)\b0x([0-9a-f]{4,16})\b`)
	reSubNamePattern     = regexp.MustCompile(`\b(sub_[0-9a-fA-F]{4,16}|fcn_[0-9a-fA-F]{4,16}|main|_start|start|WinMain|wWinMain|DllMain|JNI_OnLoad)\b`)
	reIdentCallPat       = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]{2,64})\s*\(`)
	reQuotedStrPat       = regexp.MustCompile(`"((?:[^"\\\r\n]|\\[nrt'"\\x0-7]){3,96})"`)
	reDynResolveCallPat  = regexp.MustCompile(`(?s)\b(?:GetProcAddress|dlsym|LdrGetProcedureAddress)\s*\([^;]{0,240}?"([A-Za-z_][A-Za-z0-9_]{2,64})"`)
	reModSymPat          = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_.-]{1,24})!([A-Za-z_][A-Za-z0-9_]{2,64})\b`)
	reDynamicAPITokenPat = regexp.MustCompile(`\b((?:Nt|Zw|Rtl|Ldr|BCrypt|NCrypt|WinHttp|WSA)[A-Z][A-Za-z0-9]{3,48}|(?:Create|Open|Get|Set|Reg|Enum|Find|Query|Load|Lock|Shell|Post|Send|Dispatch|Register|Connect|Write|Read|Delete|Call|Wait|Internet|Crypt|Format|Expand|Copy|Move|Remove|Lookup|Adjust|Start|Control|Change|Def|Peek|Translate|Show|Update|Destroy|Unhook|Map|Unmap|Flush|Device|Cert|Http|Dns|Net|WNet|Path|Output|Message|SH)[A-Z][a-z]+[A-Za-z0-9]*(?:Ex)?[AW])\b`)
	reWordTokenPat       = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]{4,64})\b`)
)

type lightFuncRow struct {
	ID            int64
	Name          string
	DemangledName string
	Section       string
	VA            uint64
	RVA           *uint64
	FileOffset    *uint64
	Size          uint64
	HasPseudocode bool
	HasDisasm     bool
	IsLib         bool
}

func funcSlicesFromLight(rows []lightFuncRow) []re.FuncSlice {
	out := make([]re.FuncSlice, len(rows))
	for i, r := range rows {
		out[i] = re.FuncSlice{
			ID:            r.ID,
			VA:            r.VA,
			Size:          r.Size,
			Name:          r.Name,
			DemangledName: r.DemangledName,
			Section:       r.Section,
			IsLib:         r.IsLib,
		}
	}
	return out
}

// ComputeREBinaryAttribution returns the cached (or newly computed) general-purpose
// static library / crate attribution and linker VA-range map for an artifact.
func (d *DB) ComputeREBinaryAttribution(taskID, artifactID int64, rawBlob []byte, am *re.AddressMap) (*re.BinaryAttributionReport, error) {
	art, fullAM, err := d.GetTaskArtifact(taskID, artifactID)
	if err != nil {
		return nil, err
	}
	if am == nil {
		am = fullAM
	}
	if len(rawBlob) == 0 {
		if cached := re.GetCachedBinaryAttribution(art.SHA256); cached != nil {
			return cached, nil
		}
	}
	allFuncs, err := d.loadSortedFuncIndex(0, artifactID)
	if err != nil {
		return nil, err
	}
	return re.AnalyzeBinaryLibraryAttribution(art.SHA256, rawBlob, am, art.Metadata, funcSlicesFromLight(allFuncs)), nil
}

type taskIntelItem struct {
	ID         int64
	Kind       string // intent | fact | finding | annotation
	State      string
	Summary    string
	RenamedTo  string
	Label      string
	ArtifactID int64
	SymbolID   int64
	Coords     []uint64
	SymNames   []string
	TextLower  string
}

// PickDefaultTopologyArtifactID picks the best artifact to display in Binary Topology
// when the caller did not request a specific artifact_id:
//   - If the primary artifact already has indexed functions, return it.
//   - Otherwise (e.g. primary is a container like .wim/.doc/.zip), prefer the first
//     extracted/attached artifact that has indexed functions (breaking ties by function count).
//   - Fallback to primary (or first attached artifact) if no artifact has functions yet.
func (d *DB) PickDefaultTopologyArtifactID(taskID int64) int64 {
	arts, err := d.ListTaskArtifacts(taskID)
	if err != nil || len(arts) == 0 {
		return 0
	}
	var primaryID int64
	fnCounts := make(map[int64]int, len(arts))
	for _, a := range arts {
		if a.Role == "primary" && primaryID == 0 {
			primaryID = a.ID
		}
		var cnt int
		_ = d.QueryRow(`
SELECT count(*) FROM (
    SELECT va FROM re_symbols WHERE artifact_id=$1 AND kind='function'
    UNION
    SELECT va FROM re_task_symbol_overrides WHERE task_id=$2 AND artifact_id=$1 AND COALESCE(NULLIF(kind,''),'function')='function'
) t`, a.ID, taskID).Scan(&cnt)
		fnCounts[a.ID] = cnt
	}
	if primaryID > 0 && fnCounts[primaryID] > 0 {
		return primaryID
	}
	var bestID int64
	bestScore := -1
	for _, a := range arts {
		cnt := fnCounts[a.ID]
		if cnt <= 0 {
			continue
		}
		score := cnt
		switch strings.ToLower(a.Format) {
		case "pe", "elf", "mach-o", "macho", "wasm":
			score += 1000000
		}
		if score > bestScore {
			bestScore = score
			bestID = a.ID
		}
	}
	if bestID > 0 {
		return bestID
	}
	if primaryID > 0 {
		return primaryID
	}
	return arts[0].ID
}

// BuildRETaskTopology builds either a single-artifact topology (when requestedArtifactID > 0,
// focusVA != nil, or the task has <= 1 analyzed binary) or a unified multi-binary topology
// (ArtifactID == 0) that expands every analyzed executable in a multi-stage task together
// without cross-artifact key or symbol collisions.
func (d *DB) BuildRETaskTopology(
	taskID, requestedArtifactID int64,
	focusVA *uint64,
	readBlob func(sha256 string) ([]byte, error),
) (*re.BinaryTopology, error) {
	loadSingle := func(aid int64) (*re.BinaryTopology, error) {
		var rawBlob []byte
		var am *re.AddressMap
		if aid > 0 {
			if art, fullAM, gErr := d.GetTaskArtifact(taskID, aid); gErr == nil && art != nil {
				am = fullAM
				if readBlob != nil {
					if b, bErr := readBlob(art.SHA256); bErr == nil {
						rawBlob = b
					}
				}
			}
		}
		return d.BuildREBinaryTopology(taskID, aid, focusVA, rawBlob, am)
	}

	if requestedArtifactID > 0 || focusVA != nil {
		pick := requestedArtifactID
		if pick <= 0 {
			pick = d.PickDefaultTopologyArtifactID(taskID)
		}
		return loadSingle(pick)
	}

	arts, err := d.ListTaskArtifacts(taskID)
	if err != nil || len(arts) == 0 {
		return &re.BinaryTopology{Nodes: []re.TopologyNode{}, Edges: []re.TopologyEdge{}}, err
	}

	var analyzedIDs []int64
	// Preserve ListTaskArtifacts ordering for the four-binary expansion limit.
	// Existence is enough, so avoid counting and deduplicating every VA per file.
	rows, err := d.Query(`
SELECT ta.artifact_id FROM task_artifacts ta
WHERE ta.task_id=$1 AND (
  EXISTS (SELECT 1 FROM re_symbols s WHERE s.artifact_id=ta.artifact_id AND s.kind='function')
  OR EXISTS (SELECT 1 FROM re_task_symbol_overrides o WHERE o.task_id=ta.task_id
             AND o.artifact_id=ta.artifact_id AND COALESCE(NULLIF(o.kind,''),'function')='function')
)
ORDER BY ta.created_at ASC, ta.artifact_id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		analyzedIDs = append(analyzedIDs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	totalAnalyzed := len(analyzedIDs)
	if len(analyzedIDs) <= 1 {
		pick := arts[0].ID
		for _, a := range arts {
			if a.Role == "primary" {
				pick = a.ID
				break
			}
		}
		if len(analyzedIDs) == 1 {
			pick = analyzedIDs[0]
		}
		res, lErr := loadSingle(pick)
		if res != nil {
			res.Stats.AnalyzedBinaries = totalAnalyzed
			if totalAnalyzed > 0 {
				res.Stats.ExpandedBinaries = 1
			}
		}
		return res, lErr
	}
	if len(analyzedIDs) > 4 {
		analyzedIDs = analyzedIDs[:4]
	}

	subMap := make(map[int64]*re.BinaryTopology, len(analyzedIDs))
	for _, aid := range analyzedIDs {
		sub, sErr := loadSingle(aid)
		if sErr != nil || sub == nil {
			continue
		}
		subMap[aid] = sub
	}
	dedupRemap, supersededParents := buildParentChildTopoDedup(arts, analyzedIDs, subMap)

	merged := &re.BinaryTopology{
		ArtifactID: 0, // 0 signals unified multi-binary view
		Nodes:      []re.TopologyNode{},
		Edges:      []re.TopologyEdge{},
	}
	merged.Stats.TotalArtifacts = len(arts)
	merged.Stats.AnalyzedBinaries = totalAnalyzed
	merged.Stats.ExpandedBinaries = len(analyzedIDs)
	nodeMap := make(map[string]*re.TopologyNode)
	edgeSet := make(map[string]bool)

	// Process non-superseded (e.g. unpacked child) artifacts first so their authoritative
	// nodes populate nodeMap before superseded packed parents merge findings/unique stubs.
	orderedAIDs := make([]int64, 0, len(analyzedIDs))
	for _, aid := range analyzedIDs {
		if !supersededParents[aid] {
			orderedAIDs = append(orderedAIDs, aid)
		}
	}
	for _, aid := range analyzedIDs {
		if supersededParents[aid] {
			orderedAIDs = append(orderedAIDs, aid)
		}
	}

	for _, aid := range orderedAIDs {
		sub := subMap[aid]
		if sub == nil {
			continue
		}
		if !supersededParents[aid] {
			merged.Stats.TotalFunctions += sub.Stats.TotalFunctions
			merged.Stats.DecompiledFunctions += sub.Stats.DecompiledFunctions
			merged.Stats.TotalXrefs += sub.Stats.TotalXrefs
		}

		parentRemap := dedupRemap[aid]
		remapKey := func(k string) string {
			if target, ok := parentRemap[k]; ok {
				return target
			}
			if strings.HasPrefix(k, "api:") || strings.HasPrefix(k, "str:") || strings.HasPrefix(k, "strlit:") {
				return fmt.Sprintf("a%d:%s", aid, k)
			}
			return k
		}

		for _, n := range sub.Nodes {
			if targetKey, isDup := parentRemap[n.Key]; isDup {
				// Carry over finding badges & verified state from superseded packed parent node
				// onto the authoritative unpacked child node without emitting a duplicate card.
				if dst, ok := nodeMap[targetKey]; ok {
					mergeDuplicateNodeIntel(dst, n)
				}
				continue
			}
			nk := remapKey(n.Key)
			n.Key = nk
			if n.Kind == "artifact" {
				ex, ok := nodeMap[nk]
				if !ok {
					cp := n
					nodeMap[nk] = &cp
				} else if n.ArtifactID == aid {
					// Prefer authoritative metadata/findings from the pass where this artifact was active
					if n.FindingCount > ex.FindingCount {
						ex.FindingCount = n.FindingCount
					}
					if n.AnalysisState == "verified" {
						ex.AnalysisState = "verified"
					}
					if len(n.Refs) > len(ex.Refs) {
						ex.Refs = n.Refs
					}
				}
				continue
			}
			if _, ok := nodeMap[nk]; !ok {
				cp := n
				if cp.ArtifactID == 0 {
					cp.ArtifactID = aid
				}
				nodeMap[nk] = &cp
			}
		}

		for _, e := range sub.Edges {
			src := remapKey(e.Src)
			dst := remapKey(e.Dst)
			if src == dst {
				continue
			}
			ek := src + "|" + dst + "|" + e.Kind
			if edgeSet[ek] {
				continue
			}
			edgeSet[ek] = true
			e.Src = src
			e.Dst = dst
			merged.Edges = append(merged.Edges, e)
		}
	}

	keys := make([]string, 0, len(nodeMap))
	for k := range nodeMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		n := *nodeMap[k]
		if n.Kind == "function" || n.Kind == "entry" || n.Kind == "artifact" {
			if n.AnalysisState == "verified" || n.FindingCount > 0 {
				merged.Stats.VerifiedNodes++
			} else if n.AnalysisState == "active" {
				merged.Stats.ActiveNodes++
			}
		}
		merged.Nodes = append(merged.Nodes, n)
	}
	merged.Stats.VisibleNodes = len(merged.Nodes)
	merged.Stats.VisibleEdges = len(merged.Edges)
	return merged, nil
}

// buildParentChildTopoDedup detects direct parent->child unpacked artifact pairs where
// both binaries were analyzed and share >=25% (and >=3) function VAs (e.g. a packed PE
// and its reconstructed unpacked PE at the same ImageBase). Overlapping parent function
// keys remap to the authoritative unpacked child function keys so All Stages Call Map
// renders one clean tree instead of duplicating every function twice while preserving
// unique outer packer stubs on the parent.
func buildParentChildTopoDedup(
	arts []re.Artifact,
	analyzedIDs []int64,
	subMap map[int64]*re.BinaryTopology,
) (map[int64]map[string]string, map[int64]bool) {
	parentOf := make(map[int64]int64, len(arts))
	for _, a := range arts {
		if a.ParentArtifact != nil && *a.ParentArtifact > 0 && *a.ParentArtifact != a.ID {
			parentOf[a.ID] = *a.ParentArtifact
		}
	}
	dedupRemap := make(map[int64]map[string]string)
	supersededParents := make(map[int64]bool)

	for _, childID := range analyzedIDs {
		childSub := subMap[childID]
		if childSub == nil {
			continue
		}
		parentID := parentOf[childID]
		parentSub := subMap[parentID]
		if parentID <= 0 || parentSub == nil {
			continue
		}
		childKeyByVA := make(map[uint64]string)
		for _, n := range childSub.Nodes {
			if (n.Kind == "function" || n.Kind == "entry") && n.VA != nil {
				if _, exists := childKeyByVA[*n.VA]; !exists {
					childKeyByVA[*n.VA] = n.Key
				}
			}
		}
		if len(childKeyByVA) == 0 {
			continue
		}
		var parentFnTotal, overlapCount int
		overlap := make(map[string]string)
		for _, n := range parentSub.Nodes {
			if (n.Kind == "function" || n.Kind == "entry") && n.VA != nil {
				parentFnTotal++
				if childKey, ok := childKeyByVA[*n.VA]; ok {
					overlapCount++
					overlap[n.Key] = childKey
				}
			}
		}
		if overlapCount < 3 || parentFnTotal == 0 || overlapCount*4 < parentFnTotal {
			continue
		}
		if dedupRemap[parentID] == nil {
			dedupRemap[parentID] = make(map[string]string, len(overlap))
		}
		for pk, ck := range overlap {
			dedupRemap[parentID][pk] = ck
		}
		if overlapCount*2 >= parentFnTotal {
			supersededParents[parentID] = true
		}
	}
	return dedupRemap, supersededParents
}

func mergeDuplicateNodeIntel(dst *re.TopologyNode, src re.TopologyNode) {
	if dst == nil {
		return
	}
	if src.AnalysisState == "verified" {
		dst.AnalysisState = "verified"
	}
	if src.Annotated {
		dst.Annotated = true
	}
	if len(src.Refs) > 0 {
		seen := make(map[string]bool, len(dst.Refs))
		for _, r := range dst.Refs {
			seen[fmt.Sprintf("%s:%d", r.Kind, r.ID)] = true
		}
		for _, r := range src.Refs {
			rk := fmt.Sprintf("%s:%d", r.Kind, r.ID)
			if !seen[rk] && len(dst.Refs) < 12 {
				seen[rk] = true
				dst.Refs = append(dst.Refs, r)
			}
		}
	}
	if src.FindingCount > 0 {
		seenF := 0
		for _, r := range dst.Refs {
			if r.Kind == "finding" {
				seenF++
			}
		}
		if seenF > dst.FindingCount {
			dst.FindingCount = seenF
		} else if src.FindingCount > dst.FindingCount {
			dst.FindingCount = src.FindingCount
		}
	}
}

// BuildREBinaryTopology synthesizes an interactive structural call-and-asset graph
// for a Reverse Engineering task (pure program space — separate from Exploration Graph):
//   - Multi-artifact unpack/extraction lineage (primary binary -> extracted HTML/WASM/DLL/etc.)
//   - Entry points -> author functions -> callees & callback/vtable targets
//   - External OS/library API vectors (`calls_api`) & key string/route vectors (`refs_string`)
//   - Optional coverage overlay metadata (`verified` / `active` / `annotated`, `FindingCount` badges,
//     and cross-linked `Refs`) without injecting synthetic Finding/Intent nodes or `proves` edges.
func (d *DB) BuildREBinaryTopology(taskID, requestedArtifactID int64, focusVA *uint64, rawBlob []byte, am *re.AddressMap) (*re.BinaryTopology, error) {
	arts, err := d.ListTaskArtifacts(taskID)
	if err != nil {
		return nil, err
	}
	if len(arts) == 0 {
		return &re.BinaryTopology{Nodes: []re.TopologyNode{}, Edges: []re.TopologyEdge{}}, nil
	}

	// Pick active executable (caller-requested, or smart default favoring analyzed executables over raw containers)
	targetAID := requestedArtifactID
	if targetAID <= 0 {
		targetAID = d.PickDefaultTopologyArtifactID(taskID)
	}
	var primary re.Artifact
	found := false
	for _, a := range arts {
		if targetAID > 0 && a.ID == targetAID {
			primary = a
			found = true
			break
		}
	}
	if !found {
		for _, a := range arts {
			if a.Role == "primary" {
				primary = a
				found = true
				break
			}
		}
	}
	if !found {
		primary = arts[0]
	}
	fullArt, fullAM, fullErr := d.GetTaskArtifact(taskID, primary.ID)
	if fullErr == nil && fullArt != nil {
		primary = *fullArt
		if am == nil {
			am = fullAM
		}
	}

	topo := &re.BinaryTopology{
		ArtifactID: primary.ID,
		FocusVA:    focusVA,
		Nodes:      []re.TopologyNode{},
		Edges:      []re.TopologyEdge{},
	}
	topo.Stats.TotalArtifacts = len(arts)
	_ = d.QueryRow(`
SELECT count(*), count(*) FILTER (WHERE pseudocode <> '')
FROM (
    SELECT COALESCE(NULLIF(ov.kind, ''), s.kind) AS kind,
           COALESCE(NULLIF(ov.pseudocode, ''), s.pseudocode) AS pseudocode
    FROM re_symbols s
    LEFT JOIN re_task_symbol_overrides ov
           ON ov.task_id = $2 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
    WHERE s.artifact_id = $1
    UNION ALL
    SELECT COALESCE(NULLIF(ov.kind, ''), 'function') AS kind,
           ov.pseudocode
    FROM re_task_symbol_overrides ov
    WHERE ov.task_id = $2 AND ov.artifact_id = $1
      AND NOT EXISTS (SELECT 1 FROM re_symbols s2 WHERE s2.artifact_id = ov.artifact_id AND s2.va = ov.va)
) merged
WHERE kind = 'function'`, primary.ID, taskID).
		Scan(&topo.Stats.TotalFunctions, &topo.Stats.DecompiledFunctions)
	_ = d.QueryRow(`SELECT count(*) FROM re_xrefs WHERE artifact_id=$1 AND (task_id IS NULL OR task_id=$2)`, primary.ID, taskID).
		Scan(&topo.Stats.TotalXrefs)

	// 1. Harvest AI exploration intelligence (intents, facts, findings, annotations)
	intel := d.collectRETaskIntel(taskID, primary.ID)

	nodeMap := make(map[string]*re.TopologyNode)
	edgeSet := make(map[string]bool)
	addNode := func(n re.TopologyNode) *re.TopologyNode {
		if ex, ok := nodeMap[n.Key]; ok {
			return ex
		}
		cp := n
		nodeMap[cp.Key] = &cp
		return &cp
	}
	addEdge := func(src, dst, kind, label string) {
		if src == "" || dst == "" || src == dst {
			return
		}
		ek := src + "|" + dst + "|" + kind
		if edgeSet[ek] {
			return
		}
		edgeSet[ek] = true
		topo.Edges = append(topo.Edges, re.TopologyEdge{
			Src:   src,
			Dst:   dst,
			Kind:  kind,
			Label: label,
		})
	}

	// 2. Add Artifact lineage nodes (Primary Binary -> Unpacked / Extracted child artifacts)
	var rootArtID int64
	for _, a := range arts {
		if a.Role == "primary" && rootArtID == 0 {
			rootArtID = a.ID
		}
	}
	if rootArtID == 0 {
		rootArtID = primary.ID
	}
	for _, a := range arts {
		aKey := fmt.Sprintf("art:%d", a.ID)
		state := "decompiled"
		if a.ID == primary.ID && topo.Stats.TotalFunctions == 0 {
			state = "active"
		}
		var refs []re.TopologyRefItem
		fnameLower := strings.ToLower(a.Filename)
		artTag := fmt.Sprintf("artifact_id=%d", a.ID)
		artTag2 := fmt.Sprintf("artifact %d", a.ID)
		for _, it := range intel {
			if it.ArtifactID == a.ID ||
				(fnameLower != "" && len(fnameLower) >= 4 && strings.Contains(it.TextLower, fnameLower)) ||
				strings.Contains(it.TextLower, artTag) || strings.Contains(it.TextLower, artTag2) {
				if len(refs) < 8 {
					refs = append(refs, re.TopologyRefItem{ID: it.ID, Kind: it.Kind, State: it.State, Summary: it.Summary})
				}
				if it.Kind == "fact" || it.Kind == "finding" || (it.Kind == "annotation" && it.State == "verified") {
					state = "verified"
				} else if state != "verified" && it.Kind == "intent" && (it.State == "running" || it.State == "open") {
					state = "active"
				}
			}
		}
		sub := strings.ToUpper(a.Format)
		if a.Arch != "" {
			sub += " · " + a.Arch
		}
		if len(a.Metadata.EmbeddedRuntimes) > 0 {
			sub += " · " + strings.Join(a.Metadata.EmbeddedRuntimes, "/")
		}
		sum := fmt.Sprintf("%s (%s, %d bytes) — provenance: %s", a.Filename, a.Format, a.Size, nzDefault(a.Provenance, a.Role))
		if len(refs) > 0 && refs[0].Kind == "fact" {
			sum = refs[0].Summary
		}
		fOff := uint64(0)
		addNode(re.TopologyNode{
			Key:           aKey,
			Kind:          "artifact",
			OriginClass:   "artifact",
			Label:         nzDefault(a.Filename, fmt.Sprintf("artifact_%d", a.ID)),
			Subtitle:      sub,
			Role:          nzDefault(a.Role, "artifact"),
			Summary:       sum,
			AnalysisState: state,
			ArtifactID:    a.ID,
			FileOffset:    &fOff,
			Size:          uint64(a.Size),
			Refs:          refs,
		})
		if a.ID != rootArtID {
			if a.ParentArtifact != nil && *a.ParentArtifact > 0 {
				addEdge(fmt.Sprintf("art:%d", *a.ParentArtifact), aKey, "unpacks", "extracts")
			} else if strings.EqualFold(a.Role, "extracted") {
				addEdge(fmt.Sprintf("art:%d", rootArtID), aKey, "unpacks", "extracts")
			}
		}
	}

	// 3. Load sorted function index for primary artifact (fast scan ~15ms even for 37k rows)
	allFuncs, err := d.loadSortedFuncIndex(taskID, primary.ID)
	if err != nil {
		return topo, nil
	}
	attrReport := re.AnalyzeBinaryLibraryAttribution(primary.SHA256, rawBlob, am, primary.Metadata, funcSlicesFromLight(allFuncs))
	byVA := make(map[uint64]*lightFuncRow, len(allFuncs))
	byID := make(map[int64]*lightFuncRow, len(allFuncs))
	byNameLower := make(map[string]*lightFuncRow, 256)
	for i := range allFuncs {
		fn := &allFuncs[i]
		byVA[fn.VA] = fn
		byID[fn.ID] = fn
		nl := strings.ToLower(fn.Name)
		if _, exists := byNameLower[nl]; !exists {
			byNameLower[nl] = fn
		}
		if fn.DemangledName != "" {
			dl := strings.ToLower(fn.DemangledName)
			if _, exists := byNameLower[dl]; !exists {
				byNameLower[dl] = fn
			}
		}
	}

	// Binary search helper: find function containing addr ([fn.VA, fn.VA + max(fn.Size, 1)))
	findContainingFunc := func(addr uint64) *lightFuncRow {
		if exact, ok := byVA[addr]; ok {
			return exact
		}
		idx := sort.Search(len(allFuncs), func(i int) bool {
			return allFuncs[i].VA > addr
		})
		for back := idx - 1; back >= 0 && back >= idx-3; back-- {
			cand := &allFuncs[back]
			sz := cand.Size
			if sz == 0 {
				sz = 1
			}
			if addr >= cand.VA && addr < cand.VA+sz {
				return cand
			}
		}
		return nil
	}

	// Map intelligence items onto owning functions & string/data coordinates
	funcRefs := make(map[int64][]re.TopologyRefItem)
	funcState := make(map[int64]string) // "verified" | "active"
	funcAnnotated := make(map[int64]bool)
	funcRename := make(map[int64]string)
	funcCustomRole := make(map[int64]string)
	funcCustomSummary := make(map[int64]string)
	fnAnnTexts := make(map[int64][]string)
	fnIDBComments := make(map[int64][]string)
	factMatchFns := make(map[int64]map[int64]string)    // factID -> funcID -> summary text
	findingMatchFns := make(map[int64]map[int64]string) // findingID -> funcID -> summary text
	dataCoordsFromIntel := make(map[uint64][]re.TopologyRefItem)
	intelAPIMentions := make(map[string]string) // lower api name -> "verified" | "active"

	markFuncIntel := func(fn *lightFuncRow, it taskIntelItem) {
		if fn == nil {
			return
		}
		existing := funcRefs[fn.ID]
		dup := false
		for _, r := range existing {
			if r.Kind == it.Kind && r.ID == it.ID {
				dup = true
				break
			}
		}
		if !dup && len(existing) < 10 {
			funcRefs[fn.ID] = append(existing, re.TopologyRefItem{
				ID:      it.ID,
				Kind:    it.Kind,
				State:   it.State,
				Summary: it.Summary,
			})
		}
		switch it.Kind {
		case "finding":
			funcState[fn.ID] = "verified"
			if it.Summary != "" {
				if findingMatchFns[it.ID] == nil {
					findingMatchFns[it.ID] = make(map[int64]string)
				}
				findingMatchFns[it.ID][fn.ID] = it.Summary
			}
		case "annotation":
			funcAnnotated[fn.ID] = true
			if it.Summary != "" {
				fnAnnTexts[fn.ID] = append(fnAnnTexts[fn.ID], it.Summary)
			}
			if it.RenamedTo != "" {
				funcRename[fn.ID] = it.RenamedTo
			}
			if it.Label != "" {
				funcCustomRole[fn.ID] = it.Label
			}
			if it.Summary != "" {
				funcCustomSummary[fn.ID] = it.Summary
			}
			if strings.EqualFold(it.State, "verified") {
				funcState[fn.ID] = "verified"
			}
		case "fact":
			funcState[fn.ID] = "verified"
			if it.Summary != "" {
				if factMatchFns[it.ID] == nil {
					factMatchFns[it.ID] = make(map[int64]string)
				}
				factMatchFns[it.ID][fn.ID] = it.Summary
			}
		case "intent":
			if funcState[fn.ID] != "verified" {
				if it.State == "running" || it.State == "open" {
					funcState[fn.ID] = "active"
				}
			}
		}
	}

	// Identify sibling artifact filenames so task-level facts/intents mentioning ONLY another
	// binary in a multi-PE task don't bleed their hex VAs onto this artifact's same ImageBase.
	primaryNameLower := strings.ToLower(primary.Filename)
	var otherArtNames []string
	for _, a := range arts {
		if a.ID != primary.ID && len(a.Filename) >= 4 {
			otherArtNames = append(otherArtNames, strings.ToLower(a.Filename))
		}
	}

	for _, it := range intel {
		// Strict artifact isolation: an annotation/item bound to another artifact must NEVER bleed here.
		if it.ArtifactID > 0 && it.ArtifactID != primary.ID {
			continue
		}
		// For task-wide facts/intents (ArtifactID == 0), if text explicitly names another artifact
		// in this task and does NOT mention the current artifact, skip matching its generic VAs here.
		if it.ArtifactID == 0 && primaryNameLower != "" && !strings.Contains(it.TextLower, primaryNameLower) {
			mentionsOther := false
			for _, oname := range otherArtNames {
				if strings.Contains(it.TextLower, oname) {
					mentionsOther = true
					break
				}
			}
			if mentionsOther {
				continue
			}
		}

		if it.SymbolID > 0 {
			if fn := byID[it.SymbolID]; fn != nil {
				markFuncIntel(fn, it)
				continue
			}
		}
		if it.Kind == "annotation" {
			// Annotations apply strictly to their own exact coordinate (Coords[0]), never random hex mentions in comments.
			if len(it.Coords) > 0 {
				coord := it.Coords[0]
				if fn := findContainingFunc(coord); fn != nil {
					markFuncIntel(fn, it)
				} else if coord > 0 && len(dataCoordsFromIntel[coord]) < 6 {
					dataCoordsFromIntel[coord] = append(dataCoordsFromIntel[coord], re.TopologyRefItem{
						ID:      it.ID,
						Kind:    it.Kind,
						State:   it.State,
						Summary: it.Summary,
					})
				}
			}
			continue
		}
		for _, sname := range it.SymNames {
			if fn := byNameLower[strings.ToLower(sname)]; fn != nil {
				markFuncIntel(fn, it)
			}
		}
		for _, coord := range it.Coords {
			if fn := findContainingFunc(coord); fn != nil {
				// Avoid matching generic task-level hex VAs (often from sibling PEs at the same ImageBase)
				// onto MSVC/glibc CRT boilerplate stubs.
				if !isCRTBoilerplateFunc(fn.Name, fn.DemangledName) {
					markFuncIntel(fn, it)
				}
			} else if coord > 0 {
				// Non-code address (e.g. .rodata string like 0x1ca0d9 "plugin:neon|e" or 0x110363 "finished")
				if len(dataCoordsFromIntel[coord]) < 6 {
					dataCoordsFromIntel[coord] = append(dataCoordsFromIntel[coord], re.TopologyRefItem{
						ID:      it.ID,
						Kind:    it.Kind,
						State:   it.State,
						Summary: it.Summary,
					})
				}
			}
		}
	}

	// Load active task-scoped re_idb_ops (rename_symbol, rename_lvar, retype_*, set_comment)
	// in chronological order so Binary Topology cards & drawer always display renamed symbols
	// and analyst notes written via IDA / Managed Code Overlay.
	if activeOps, opErr := d.ListActiveREIDBOpsAsc(taskID, primary.ID); opErr == nil && len(activeOps) > 0 {
		for _, op := range activeOps {
			if op.Reverted {
				continue
			}
			var fn *lightFuncRow
			if op.SymbolID != nil && *op.SymbolID > 0 {
				fn = byID[*op.SymbolID]
			}
			if fn == nil && op.FuncVA != nil && *op.FuncVA > 0 {
				fn = findContainingFunc(*op.FuncVA)
			}
			if fn == nil && op.VA > 0 {
				fn = findContainingFunc(op.VA)
			}
			if fn == nil {
				if oldN := strings.TrimSpace(op.OldValue); oldN != "" {
					fn = byNameLower[strings.ToLower(oldN)]
				}
			}
			if fn == nil {
				if tgtN := strings.TrimSpace(op.TargetName); tgtN != "" {
					fn = byNameLower[strings.ToLower(tgtN)]
				}
			}
			if fn == nil {
				continue
			}
			val := strings.TrimSpace(op.NewValue)
			switch op.OpKind {
			case "rename_symbol":
				if val != "" {
					funcRename[fn.ID] = val
					if !isCRTBoilerplateFunc(fn.Name, fn.DemangledName) {
						funcAnnotated[fn.ID] = true
						funcState[fn.ID] = "verified"
					}
				}
			case "set_comment":
				if val == "" {
					continue
				}
				fnIDBComments[fn.ID] = append(fnIDBComments[fn.ID], val)
				if !isCRTBoilerplateFunc(fn.Name, fn.DemangledName) {
					funcAnnotated[fn.ID] = true
					if funcState[fn.ID] == "" {
						funcState[fn.ID] = "verified"
					}
					if op.VA == fn.VA {
						funcCustomSummary[fn.ID] = truncateRunes(val, 220)
					}
				}
			case "rename_lvar", "retype_lvar", "retype_symbol":
				if !isCRTBoilerplateFunc(fn.Name, fn.DemangledName) {
					funcAnnotated[fn.ID] = true
					if funcState[fn.ID] == "" {
						funcState[fn.ID] = "verified"
					}
				}
			}
		}
	}

	// 4. Build Seed Function Set
	seedSet := make(map[int64]*lightFuncRow)
	entryFuncIDs := make(map[int64]bool)

	addSeed := func(fn *lightFuncRow, isEntry bool) {
		if fn == nil {
			return
		}
		seedSet[fn.ID] = fn
		if isEntry {
			entryFuncIDs[fn.ID] = true
		}
	}

	if focusVA != nil {
		if f := findContainingFunc(*focusVA); f != nil {
			addSeed(f, entryFuncIDs[f.ID])
		}
	}

	// In global overview mode (focusVA == nil), seed entry points, exports, and all AI-touched functions.
	// In focused mode (focusVA != nil && seedSet non-empty), keep the seed tight around the focused function
	// so the operator gets a clean 2-hop call/callback/API/string neighborhood subgraph.
	if len(seedSet) == 0 {
		if primary.Metadata.EntryPointVA != nil {
			if epFn := findContainingFunc(*primary.Metadata.EntryPointVA); epFn != nil {
				addSeed(epFn, true)
			}
		}
		for _, exp := range primary.Metadata.Exports {
			if exp.VA != nil {
				if fn := findContainingFunc(*exp.VA); fn != nil && len(seedSet) < 30 {
					addSeed(fn, true)
				}
			}
		}
		for i := range allFuncs {
			fn := &allFuncs[i]
			nl := strings.ToLower(fn.Name)
			if nl == "main" || nl == "_main" || nl == "start" || nl == "_start" ||
				nl == "winmain" || nl == "wwinmain" || nl == "dllmain" || nl == "rust_main" || nl == "jni_onload" {
				addSeed(fn, true)
			}
			if _, hasIntel := funcRefs[fn.ID]; hasIntel {
				addSeed(fn, false)
			} else if len(fnIDBComments[fn.ID]) > 0 {
				addSeed(fn, false)
			}
		}
	} else {
		// Still mark entryFuncIDs so entry badges remain accurate in focused mode
		if primary.Metadata.EntryPointVA != nil {
			if epFn := findContainingFunc(*primary.Metadata.EntryPointVA); epFn != nil {
				entryFuncIDs[epFn.ID] = true
			}
		}
		for i := range allFuncs {
			fn := &allFuncs[i]
			nl := strings.ToLower(fn.Name)
			if nl == "main" || nl == "_main" || nl == "start" || nl == "_start" ||
				nl == "winmain" || nl == "wwinmain" || nl == "dllmain" || nl == "rust_main" || nl == "jni_onload" {
				entryFuncIDs[fn.ID] = true
			}
		}
	}

	// If very few seeds exist yet (e.g. brand-new upload) and not in focused mode, seed up to 20 decompiled user functions near entry/main
	if focusVA == nil && len(seedSet) < 12 && len(allFuncs) > 0 {
		anchorVA := allFuncs[0].VA
		if primary.Metadata.EntryPointVA != nil {
			anchorVA = *primary.Metadata.EntryPointVA
		}
		if mFn := byNameLower["main"]; mFn != nil {
			anchorVA = mFn.VA
		}
		cands := make([]*lightFuncRow, 0, 128)
		for i := range allFuncs {
			fn := &allFuncs[i]
			if fn.HasPseudocode && fn.Size >= 32 {
				cands = append(cands, fn)
			}
			if len(cands) >= 200 {
				break
			}
		}
		sort.Slice(cands, func(i, j int) bool {
			di := absDiffU64(cands[i].VA, anchorVA)
			dj := absDiffU64(cands[j].VA, anchorVA)
			return di < dj
		})
		for _, c := range cands {
			if len(seedSet) >= 20 {
				break
			}
			addSeed(c, false)
		}
	}

	// 5. Expand 1-2 hops of call/callback/data xrefs from seed functions
	selectedFuncs := make(map[int64]*lightFuncRow, len(seedSet)+80)
	for id, fn := range seedSet {
		selectedFuncs[id] = fn
	}

	type rawXrefEdge struct {
		fromFn *lightFuncRow
		toVA   uint64
		toSym  string
		kind   string
	}
	var rawEdges []rawXrefEdge
	outCount := make(map[int64]int)
	inCount := make(map[int64]int)

	// Helper to fetch outgoing xrefs inside [fn.VA, fn.VA+fn.Size) using idx_re_xrefs_from_va
	fetchOutgoingForFunc := func(fn *lightFuncRow, rowLimit int) {
		sz := fn.Size
		if sz == 0 {
			sz = 64
		}
		// Cap huge >64KB functions to reasonable xref sample so one mega-dispatcher doesn't pull 20k rows
		rows, qErr := d.Query(`
SELECT to_va, COALESCE(to_symbol,''), kind
FROM re_xrefs
WHERE artifact_id = $1 AND (task_id IS NULL OR task_id = $5) AND from_va >= $2 AND from_va < $3 AND to_va IS NOT NULL
ORDER BY CASE WHEN kind = 'call' THEN 0 ELSE 1 END ASC, id ASC
LIMIT $4`, primary.ID, int64(fn.VA), int64(fn.VA+sz), rowLimit, taskID)
		if qErr != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var tva int64
			var tsym, k string
			if rows.Scan(&tva, &tsym, &k) == nil && tva > 0 {
				rawEdges = append(rawEdges, rawXrefEdge{fromFn: fn, toVA: uint64(tva), toSym: tsym, kind: k})
			}
		}
	}

	// Helper to fetch incoming callers to fn.VA using idx_re_xrefs_to_va
	fetchIncomingForFunc := func(fn *lightFuncRow, rowLimit int) {
		rows, qErr := d.Query(`
SELECT from_va, kind
FROM re_xrefs
WHERE artifact_id = $1 AND (task_id IS NULL OR task_id = $4) AND to_va = $2 AND from_va IS NOT NULL
LIMIT $3`, primary.ID, int64(fn.VA), rowLimit, taskID)
		if qErr != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var fva int64
			var k string
			if rows.Scan(&fva, &k) == nil && fva > 0 {
				if caller := findContainingFunc(uint64(fva)); caller != nil && caller.ID != fn.ID {
					rawEdges = append(rawEdges, rawXrefEdge{fromFn: caller, toVA: fn.VA, toSym: fn.Name, kind: k})
				}
			}
		}
	}

	maxFuncs := 68
	if focusVA != nil {
		maxFuncs = 56
	}

	// Hop 1 around seeds
	seedList := make([]*lightFuncRow, 0, len(seedSet))
	for _, fn := range seedSet {
		seedList = append(seedList, fn)
	}
	sort.Slice(seedList, func(i, j int) bool { return seedList[i].VA < seedList[j].VA })

	for _, fn := range seedList {
		perFnLimit := 80
		if focusVA != nil && findContainingFunc(*focusVA) == fn {
			perFnLimit = 140
		}
		fetchOutgoingForFunc(fn, perFnLimit)
		fetchIncomingForFunc(fn, 40)
	}

	// Promote high-value 1-hop neighbor functions into selectedFuncs (prioritizing decompiled & bridge nodes!)
	neighborScore := make(map[int64]int)
	neighborPtr := make(map[int64]*lightFuncRow)
	for _, reEdge := range rawEdges {
		if _, ok := selectedFuncs[reEdge.fromFn.ID]; !ok {
			neighborPtr[reEdge.fromFn.ID] = reEdge.fromFn
			neighborScore[reEdge.fromFn.ID] += 3
		}
		if callee := findContainingFunc(reEdge.toVA); callee != nil && callee.VA == reEdge.toVA {
			if _, ok := selectedFuncs[callee.ID]; !ok {
				neighborPtr[callee.ID] = callee
				pts := 2
				if callee.HasPseudocode {
					pts += 4
				}
				if callee.Size >= 48 && callee.Size <= 32768 {
					pts += 2
				}
				neighborScore[callee.ID] += pts
			}
		}
	}
	type scoredFn struct {
		fn    *lightFuncRow
		score int
	}
	var cands []scoredFn
	for id, fn := range neighborPtr {
		cands = append(cands, scoredFn{fn: fn, score: neighborScore[id]})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].fn.VA < cands[j].fn.VA
	})
	var hop1Added []*lightFuncRow
	for _, c := range cands {
		if len(selectedFuncs) >= maxFuncs {
			break
		}
		selectedFuncs[c.fn.ID] = c.fn
		hop1Added = append(hop1Added, c.fn)
	}

	// Hop 2: fetch outgoing edges for top hop-1 functions so multi-step chains connect cleanly!
	for idx, fn := range hop1Added {
		if idx >= 30 {
			break
		}
		fetchOutgoingForFunc(fn, 35)
	}

	// 6. Load pseudocode snippets for selected functions so we can extract API calls, inline strings, & roles!
	pseudoByID := d.loadPseudocodeForSymbolIDs(taskID, primary.ID, selectedFuncs)

	// Build known external API lookup map from primary.Metadata.Imports + well-known OS/runtime APIs
	importSet := make(map[string]string) // lower -> canonical name
	for _, imp := range primary.Metadata.Imports {
		clean := cleanImportSymbolName(imp.Name)
		if len(clean) >= 3 {
			importSet[strings.ToLower(clean)] = clean
		}
	}
	for _, wk := range wellKnownAPINames {
		lw := strings.ToLower(wk)
		if _, exists := importSet[lw]; !exists {
			importSet[lw] = wk
		}
	}
	for _, it := range intel {
		for lw := range importSet {
			if len(lw) >= 5 && strings.Contains(it.TextLower, lw) {
				if it.Kind == "fact" || it.Kind == "finding" || it.Kind == "annotation" {
					intelAPIMentions[lw] = "verified"
				} else if intelAPIMentions[lw] != "verified" && it.Kind == "intent" && (it.State == "running" || it.State == "open") {
					intelAPIMentions[lw] = "active"
				}
			}
		}
	}

	fnAPIs := make(map[int64][]string)
	fnResolvedAPIs := make(map[int64][]string)
	fnStrings := make(map[int64][]string)
	appendUnique := func(m map[int64][]string, id int64, val string, capN int) {
		val = strings.TrimSpace(val)
		if val == "" || len(m[id]) >= capN {
			return
		}
		for _, cur := range m[id] {
			if strings.EqualFold(cur, val) {
				return
			}
		}
		m[id] = append(m[id], val)
	}

	// Build single-function fact & finding text maps: only facts/findings bound uniquely to
	// 1 function contribute to resolved_apis or fallback card summaries so multi-function
	// task summaries never smear across unrelated function cards (full refs stay in node.Refs).
	fnSingleFactTexts := make(map[int64][]string)
	for _, fnMap := range factMatchFns {
		if len(fnMap) == 1 {
			for fid, txt := range fnMap {
				fnSingleFactTexts[fid] = append(fnSingleFactTexts[fid], txt)
			}
		}
	}
	fnSingleFindingTexts := make(map[int64][]string)
	for _, fnMap := range findingMatchFns {
		if len(fnMap) == 1 {
			for fid, txt := range fnMap {
				fnSingleFindingTexts[fid] = append(fnSingleFindingTexts[fid], txt)
			}
		}
	}
	for fid, txts := range fnSingleFindingTexts {
		if funcCustomSummary[fid] == "" && len(txts) > 0 {
			funcCustomSummary[fid] = txts[0]
		}
	}
	for fid, txts := range fnSingleFactTexts {
		if funcCustomSummary[fid] == "" && len(txts) > 0 {
			funcCustomSummary[fid] = txts[0]
		}
	}

	// Extract direct IAT API calls, static GetProcAddress/dlsym resolutions, & quoted string literals from Hex-Rays pseudocode
	dynResolvedByPseudo := make(map[int64]map[string]bool) // fnID -> lower bare sym name resolved via GetProcAddress/dlsym
	for id, code := range pseudoByID {
		if code == "" {
			continue
		}
		for _, dm := range reDynResolveCallPat.FindAllStringSubmatch(code, 32) {
			sym := strings.TrimSpace(dm[1])
			if sym == "" || isNoiseCKeyword(sym) {
				continue
			}
			appendUnique(fnResolvedAPIs, id, sym, 12)
			if dynResolvedByPseudo[id] == nil {
				dynResolvedByPseudo[id] = make(map[string]bool)
			}
			dynResolvedByPseudo[id][strings.ToLower(sym)] = true
		}
		for _, m := range reIdentCallPat.FindAllStringSubmatch(code, 250) {
			ident := m[1]
			if dynResolvedByPseudo[id][strings.ToLower(ident)] {
				// Resolved dynamically via GetProcAddress/dlsym inside this same function (e.g. local fn-ptr `strlen`)
				continue
			}
			if canon, ok := importSet[strings.ToLower(ident)]; ok && !isNoiseCKeyword(canon) {
				appendUnique(fnAPIs, id, canon, 12)
			}
		}
		for _, sm := range reQuotedStrPat.FindAllStringSubmatch(code, 80) {
			lit := strings.TrimSpace(sm[1])
			if isInterestingStringLiteral(lit) {
				appendUnique(fnStrings, id, lit, 8)
			}
		}
	}

	// Also wire string coordinates mentioned in Facts/Intents (even inside >64KB functions or before Hex-Rays!)
	if focusVA == nil {
		for dataVA, refs := range dataCoordsFromIntel {
			strVal := readPrintableStringAtVA(rawBlob, am, dataVA)
			if !isInterestingStringLiteral(strVal) {
				continue
			}
			sKey := fmt.Sprintf("str:0x%x", dataVA)
			vaCopy := dataVA
			sState := "decompiled"
			for _, r := range refs {
				if r.Kind == "fact" || r.Kind == "finding" {
					sState = "verified"
					break
				}
			}
			addNode(re.TopologyNode{
				Key:           sKey,
				Kind:          "string",
				OriginClass:   "string",
				Label:         truncateRunes(fmt.Sprintf("%q", strVal), 34),
				Subtitle:      fmt.Sprintf("VA 0x%x", dataVA),
				Role:          classifyStringRole(strVal),
				Summary:       fmt.Sprintf("String literal %q at VA 0x%x", strVal, dataVA),
				AnalysisState: sState,
				ArtifactID:    primary.ID,
				VA:            &vaCopy,
				Refs:          refs,
			})
			// Find functions referencing dataVA via DB xrefs or fast byte-level scan
			var referrers []*lightFuncRow
			xRows, xErr := d.Query(`SELECT from_va FROM re_xrefs WHERE artifact_id=$1 AND (task_id IS NULL OR task_id=$3) AND to_va=$2 AND from_va IS NOT NULL LIMIT 16`, primary.ID, int64(dataVA), taskID)
			if xErr == nil {
				for xRows.Next() {
					var fva int64
					if xRows.Scan(&fva) == nil {
						if rfn := findContainingFunc(uint64(fva)); rfn != nil {
							referrers = append(referrers, rfn)
						}
					}
				}
				_ = xRows.Close()
			}
			if len(referrers) == 0 && len(rawBlob) > 0 {
				for _, sx := range re.ScanBinaryXrefs(rawBlob, am, primary.Metadata, dataVA, primary.Bits, primary.Arch, 12) {
					if sx.FromVA != nil {
						if rfn := findContainingFunc(*sx.FromVA); rfn != nil {
							referrers = append(referrers, rfn)
						}
					}
				}
			}
			for _, rfn := range referrers {
				selectedFuncs[rfn.ID] = rfn
				appendUnique(fnStrings, rfn.ID, strVal, 8)
				addEdge(fmt.Sprintf("fn:%d", rfn.ID), sKey, "refs_string", "refs")
			}
		}
	}

	// 7. Wire function-to-function call/callback edges + xref-discovered strings/APIs
	for _, ed := range rawEdges {
		if _, srcSelected := selectedFuncs[ed.fromFn.ID]; !srcSelected {
			continue
		}
		if callee := findContainingFunc(ed.toVA); callee != nil && callee.VA == ed.toVA {
			if _, dstSelected := selectedFuncs[callee.ID]; dstSelected && callee.ID != ed.fromFn.ID {
				edgeKind := "calls"
				edgeLbl := "calls"
				if ed.kind == "data_read" || ed.kind == "data_write" {
					edgeKind = "callback"
					edgeLbl = "callback/ref"
				}
				addEdge(fmt.Sprintf("fn:%d", ed.fromFn.ID), fmt.Sprintf("fn:%d", callee.ID), edgeKind, edgeLbl)
				outCount[ed.fromFn.ID]++
				inCount[callee.ID]++
				continue
			}
		}
		// Check if ed.toSym is an imported external API
		if ed.toSym != "" {
			clean := cleanImportSymbolName(ed.toSym)
			if canon, ok := importSet[strings.ToLower(clean)]; ok && !isNoiseCKeyword(canon) {
				appendUnique(fnAPIs, ed.fromFn.ID, canon, 12)
				continue
			}
		}
		// Check if ed.toVA points to an interesting string in .rodata/.rdata
		if len(rawBlob) > 0 && len(fnStrings[ed.fromFn.ID]) < 6 && (ed.kind == "data_read" || ed.kind == "string_ref") {
			if sLit := readPrintableStringAtVA(rawBlob, am, ed.toVA); isInterestingStringLiteral(sLit) {
				appendUnique(fnStrings, ed.fromFn.ID, sLit, 8)
			}
		}
	}

	// 8. Emit Function / Entry nodes + top API & String nodes
	apiNodeCount := 0
	strNodeCount := 0
	primaryArtKey := fmt.Sprintf("art:%d", primary.ID)

	orderedFns := make([]*lightFuncRow, 0, len(selectedFuncs))
	for _, fn := range selectedFuncs {
		orderedFns = append(orderedFns, fn)
	}
	sort.Slice(orderedFns, func(i, j int) bool { return orderedFns[i].VA < orderedFns[j].VA })

	for _, fn := range orderedFns {
		fKey := fmt.Sprintf("fn:%d", fn.ID)
		kind := "function"
		if entryFuncIDs[fn.ID] {
			kind = "entry"
		}
		aState := "unexplored"
		if fn.HasPseudocode {
			aState = "decompiled"
		}
		if st := funcState[fn.ID]; st != "" {
			aState = st
		}

		dispName := fn.Name
		if rn := funcRename[fn.ID]; rn != "" {
			dispName = rn
		} else if fn.DemangledName != "" && len(fn.DemangledName) <= 44 {
			dispName = fn.DemangledName
		}

		apis := fnAPIs[fn.ID]
		strs := fnStrings[fn.ID]

		// Extract dynamically resolved APIs for this function from:
		// 1) static GetProcAddress/dlsym/LdrGetProcedureAddress calls already collected in fnResolvedAPIs[fn.ID]
		// 2) function's own annotations (fnAnnTexts), IDA comments (fnIDBComments), and single-function facts
		directAPISet := make(map[string]bool, len(apis))
		for _, a := range apis {
			directAPISet[strings.ToLower(a)] = true
		}
		var resolvedAPIs []string
		addResolved := func(cand string, allowBoilerplate bool) {
			cand = strings.TrimSpace(cand)
			if cand == "" || len(resolvedAPIs) >= 12 {
				return
			}
			isQualified := strings.Contains(cand, "!")
			bare := cand
			if isQualified {
				if idx := strings.IndexByte(cand, '!'); idx > 0 {
					bare = cand[idx+1:]
				}
			}
			if !allowBoilerplate && !isQualified && isLowSignalBoilerplateAPI(bare) {
				return
			}
			// Skip bare names already present as direct IAT calls in this function
			if !isQualified && directAPISet[strings.ToLower(bare)] {
				return
			}
			for i, cur := range resolvedAPIs {
				if strings.EqualFold(cur, cand) {
					return
				}
				// Upgrade bare "strlen" -> qualified "ucrtbase!strlen"
				if isQualified && !strings.Contains(cur, "!") && strings.EqualFold(cur, bare) {
					resolvedAPIs[i] = cand
					return
				}
				// Don't add bare "strlen" if "ucrtbase!strlen" is already present
				if !isQualified && strings.Contains(cur, "!") {
					if idx := strings.IndexByte(cur, '!'); idx > 0 && strings.EqualFold(cur[idx+1:], bare) {
						return
					}
				}
			}
			resolvedAPIs = append(resolvedAPIs, cand)
		}
		for _, r := range fnResolvedAPIs[fn.ID] {
			addResolved(r, true) // explicitly from GetProcAddress/dlsym
		}
		for _, txt := range fnAnnTexts[fn.ID] {
			for _, r := range extractResolvedAPIsFromText(txt) {
				addResolved(r, false)
			}
		}
		for _, txt := range fnIDBComments[fn.ID] {
			for _, r := range extractResolvedAPIsFromText(txt) {
				addResolved(r, false)
			}
		}
		for _, txt := range fnSingleFactTexts[fn.ID] {
			for _, r := range extractResolvedAPIsFromText(txt) {
				addResolved(r, false)
			}
		}

		role := funcCustomRole[fn.ID]
		if role == "" {
			role = inferFunctionRole(dispName, fn.Size, entryFuncIDs[fn.ID], outCount[fn.ID], apis, strs, pseudoByID[fn.ID])
		}
		originClass := classifyFunctionOrigin(fn.Name, fn.DemangledName, fn.Section, fn.Size, entryFuncIDs[fn.ID], role, apis, strs, pseudoByID[fn.ID])
		libOwner, origReason := "", ""
		if a, ok := attrReport.LookupFuncID(fn.ID); ok {
			if a.OriginClass == "native_lib" || a.OriginClass == "dynamic_api" {
				originClass = a.OriginClass
				libOwner = a.Owner
				origReason = a.Reason
			} else if a.OriginClass == "user" && a.Reason != "unattributed" {
				originClass = "user"
				libOwner = a.Owner
				origReason = a.Reason
			}
		}
		if isCRTBoilerplateFunc(fn.Name, fn.DemangledName) {
			originClass = "native_lib"
			if libOwner == "" {
				libOwner = "crt"
			}
		}
		originClass = promoteAnnotatedSmallUserFunc(originClass, libOwner, origReason, fn.Name, fn.DemangledName, funcAnnotated[fn.ID] || funcRename[fn.ID] != "")

		summary := funcCustomSummary[fn.ID]
		if summary == "" {
			summary = synthesizeFunctionSummary(dispName, fn.VA, fn.Size, role, apis, strs, outCount[fn.ID], inCount[fn.ID])
		}

		vaCopy := fn.VA
		addNode(re.TopologyNode{
			Key:           fKey,
			Kind:          kind,
			OriginClass:   originClass,
			LibraryOwner:  libOwner,
			OriginReason:  origReason,
			Label:         dispName,
			Subtitle:      role,
			Role:          role,
			Summary:       summary,
			AnalysisState: aState,
			Annotated:     funcAnnotated[fn.ID],
			ArtifactID:    primary.ID,
			SymbolID:      fn.ID,
			VA:            &vaCopy,
			RVA:           fn.RVA,
			FileOffset:    fn.FileOffset,
			Size:          fn.Size,
			Section:       fn.Section,
			HasPseudocode: fn.HasPseudocode,
			HasDisasm:     fn.HasDisasm,
			APIs:          apis,
			ResolvedAPIs:  resolvedAPIs,
			Strings:       strs,
			InDegree:      inCount[fn.ID],
			OutDegree:     outCount[fn.ID],
			Refs:          funcRefs[fn.ID],
		})

		if entryFuncIDs[fn.ID] {
			addEdge(primaryArtKey, fKey, "entry", "entry")
		}

		// Materialize ONLY high-signal Dynamic API nodes (skipping CRT/allocator boilerplate like free/memcpy/g_object_unref)
		prioritize := aState == "verified" || aState == "active" || kind == "entry" || (focusVA != nil && findContainingFunc(*focusVA) == fn)
		maxAPIPerFn := 1
		if prioritize {
			maxAPIPerFn = 3
		}
		emittedAPIs := 0
		for _, apiName := range apis {
			if emittedAPIs >= maxAPIPerFn || apiNodeCount >= 24 {
				break
			}
			if isLowSignalBoilerplateAPI(apiName) {
				continue
			}
			emittedAPIs++
			apiKey := "api:" + apiName
			apiState := "decompiled"
			if st := intelAPIMentions[strings.ToLower(apiName)]; st != "" {
				apiState = st
			}
			if _, exists := nodeMap[apiKey]; !exists {
				apiNodeCount++
				cat := classifyAPICategory(apiName)
				addNode(re.TopologyNode{
					Key:           apiKey,
					Kind:          "api",
					OriginClass:   "dynamic_api",
					Label:         apiName,
					Subtitle:      cat,
					Role:          cat,
					Summary:       fmt.Sprintf("Dynamic external API / PLT import %s (%s)", apiName, cat),
					AnalysisState: apiState,
					ArtifactID:    primary.ID,
				})
			} else if apiState == "verified" {
				nodeMap[apiKey].AnalysisState = "verified"
			}
			addEdge(fKey, apiKey, "calls_api", "API")
		}

		// Materialize key high-signal String nodes for prioritized functions
		if prioritize {
			emittedStrs := 0
			for _, rawVal := range strs {
				sVal := trimConcatenatedRodataString(rawVal)
				if !isGraphWorthyStringLiteral(sVal) {
					continue
				}
				if emittedStrs >= 2 || strNodeCount >= 18 {
					break
				}
				// Skip if already linked via exact VA string node
				alreadyLinked := false
				probe := sVal
				if len(probe) > 16 {
					probe = probe[:16]
				}
				for _, existingEdge := range topo.Edges {
					if existingEdge.Src == fKey && existingEdge.Kind == "refs_string" {
						if sn, ok := nodeMap[existingEdge.Dst]; ok && (strings.Contains(sn.Summary, probe) || strings.Contains(sn.Label, probe)) {
							alreadyLinked = true
							break
						}
					}
				}
				if alreadyLinked {
					continue
				}
				emittedStrs++
				strKey := "strlit:" + sanitizeNodeKey(sVal)
				sState := "decompiled"
				sLower := strings.ToLower(sVal)
				for _, it := range intel {
					if len(sLower) >= 5 && strings.Contains(it.TextLower, sLower) {
						if it.Kind == "fact" || it.Kind == "finding" || it.Kind == "annotation" {
							sState = "verified"
							break
						}
					}
				}
				if _, exists := nodeMap[strKey]; !exists {
					strNodeCount++
					sRole := classifyStringRole(sVal)
					addNode(re.TopologyNode{
						Key:           strKey,
						Kind:          "string",
						OriginClass:   "string",
						Label:         truncateRunes(fmt.Sprintf("%q", sVal), 32),
						Subtitle:      sRole,
						Role:          sRole,
						Summary:       fmt.Sprintf("Referenced string constant %q (%s)", sVal, sRole),
						AnalysisState: sState,
						ArtifactID:    primary.ID,
					})
				}
				addEdge(fKey, strKey, "refs_string", "refs")
			}
		}
	}

	// 9. Attach finding references & badge counts onto bound binary nodes (functions / artifact).
	// Findings themselves live in the Exploration Graph & Findings tab; Binary Topology stays a pure program map.
	nodeFindings := make(map[string]map[int64]struct{})
	attachFindingToNode := func(nodeKey string, fid int64, sev, title, summary string) bool {
		n, ok := nodeMap[nodeKey]
		if !ok || n == nil {
			return false
		}
		if nodeFindings[nodeKey] == nil {
			nodeFindings[nodeKey] = make(map[int64]struct{})
		}
		if _, dup := nodeFindings[nodeKey][fid]; dup {
			return true
		}
		nodeFindings[nodeKey][fid] = struct{}{}
		n.FindingCount++
		n.AnalysisState = "verified"
		hasRef := false
		for _, r := range n.Refs {
			if r.Kind == "finding" && r.ID == fid {
				hasRef = true
				break
			}
		}
		if !hasRef {
			text := strings.TrimSpace(title)
			if summary != "" && !strings.EqualFold(text, strings.TrimSpace(summary)) {
				if text != "" {
					text = text + " — " + summary
				} else {
					text = summary
				}
			}
			n.Refs = append(n.Refs, re.TopologyRefItem{
				ID:      fid,
				Kind:    "finding",
				State:   strings.ToUpper(sev),
				Summary: truncateRunes(nzDefault(text, fmt.Sprintf("Finding #%d", fid)), 180),
			})
		}
		return true
	}

	fRows, fErr := d.Query(`
SELECT f.id, COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'finding'), COALESCE(f.severity,'info'), COALESCE(f.summary,''),
       b.artifact_id, b.va, COALESCE(b.symbol_name,''),
       (SELECT count(*) FROM finding_artifact_bindings b2 WHERE b2.finding_id = f.id) AS total_bindings
FROM findings f
LEFT JOIN finding_artifact_bindings b ON b.finding_id = f.id AND b.artifact_id = $2
WHERE f.task_id = $1`, taskID, primary.ID)
	if fErr == nil {
		for fRows.Next() {
			var fid int64
			var vtype, sev, fsum, bsym string
			var bAid, bva sql.NullInt64
			var totalBindings int
			if fRows.Scan(&fid, &vtype, &sev, &fsum, &bAid, &bva, &bsym, &totalBindings) == nil {
				// Skip findings that are bound exclusively to other artifacts in this task
				if !bAid.Valid && totalBindings > 0 {
					continue
				}
				linked := false
				if bva.Valid {
					if fn := findContainingFunc(uint64(bva.Int64)); fn != nil {
						linked = attachFindingToNode(fmt.Sprintf("fn:%d", fn.ID), fid, sev, vtype, fsum)
					}
				}
				if !linked && bsym != "" {
					if fn := byNameLower[strings.ToLower(bsym)]; fn != nil {
						linked = attachFindingToNode(fmt.Sprintf("fn:%d", fn.ID), fid, sev, vtype, fsum)
					}
				}
				if !linked && (bAid.Valid || totalBindings == 0) {
					attachFindingToNode(primaryArtKey, fid, sev, vtype, fsum)
				}
			}
		}
		_ = fRows.Close()
	}

	// Mark analyzed coverage overlay on call/unpack vectors connecting verified/active/annotated binary entities
	isAnalyzedNode := func(n *re.TopologyNode) bool {
		if n == nil {
			return false
		}
		return n.Annotated || n.FindingCount > 0 || n.AnalysisState == "verified" || n.AnalysisState == "active"
	}
	for i := range topo.Edges {
		sn := nodeMap[topo.Edges[i].Src]
		dn := nodeMap[topo.Edges[i].Dst]
		if topo.Edges[i].Kind == "unpacks" {
			topo.Edges[i].AnalyzedFlow = true
		} else if isAnalyzedNode(sn) && isAnalyzedNode(dn) {
			topo.Edges[i].AnalyzedFlow = true
		} else if sn != nil && sn.Kind == "artifact" && dn != nil && (dn.Kind == "entry" || isAnalyzedNode(dn)) {
			topo.Edges[i].AnalyzedFlow = true
		}
	}

	// Finalize deterministic node ordering & stats (count verified/active on binary code & artifact entities)
	keys := make([]string, 0, len(nodeMap))
	for k := range nodeMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		n := *nodeMap[k]
		if n.Kind == "function" || n.Kind == "entry" || n.Kind == "artifact" {
			if n.AnalysisState == "verified" || n.FindingCount > 0 {
				topo.Stats.VerifiedNodes++
			} else if n.AnalysisState == "active" {
				topo.Stats.ActiveNodes++
			}
		}
		topo.Nodes = append(topo.Nodes, n)
	}
	topo.Stats.VisibleNodes = len(topo.Nodes)
	topo.Stats.VisibleEdges = len(topo.Edges)
	return topo, nil
}

func (d *DB) collectRETaskIntel(taskID, primaryArtifactID int64) []taskIntelItem {
	var out []taskIntelItem

	// 1. Analyst & Agent RE Annotations
	anns, _ := d.ListREAnnotations(taskID, 0)
	for _, a := range anns {
		var coords []uint64
		if a.VA != nil {
			coords = append(coords, *a.VA)
		}
		var sid int64
		if a.SymbolID != nil {
			sid = *a.SymbolID
		}
		sum := a.Comment
		if a.RenamedTo != "" {
			sum = fmt.Sprintf("[%s] %s", a.RenamedTo, a.Comment)
		}
		out = append(out, taskIntelItem{
			ID:         a.ID,
			Kind:       "annotation",
			State:      a.Status,
			Summary:    sum,
			RenamedTo:  a.RenamedTo,
			Label:      a.Label,
			ArtifactID: a.ArtifactID,
			SymbolID:   sid,
			Coords:     coords,
			SymNames:   nil,
			TextLower:  strings.ToLower(a.Comment + " " + a.EvidenceRef),
		})
	}

	// 2. Exploration Graph Nodes (Facts, Intents, Findings)
	rows, err := d.Query(`
SELECT n.id, n.kind, n.state, n.payload::text
FROM exploration_nodes n
JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE t.id = $1 AND n.kind IN ('fact', 'intent', 'finding') AND n.delete_reason IS NULL
ORDER BY n.id DESC
LIMIT 300`, taskID)
	if err == nil {
		for rows.Next() {
			var id int64
			var kind, state, payloadRaw string
			if rows.Scan(&id, &kind, &state, &payloadRaw) != nil {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal([]byte(payloadRaw), &p)
			summary, _ := p["summary"].(string)
			detail, _ := p["detail"].(string)
			evidence, _ := p["evidence"].(string)
			combined := strings.TrimSpace(summary + "\n" + detail + "\n" + evidence)
			dispSum := summary
			if dispSum == "" {
				dispSum = truncateRunes(detail, 180)
			} else if detail != "" && kind == "fact" {
				dispSum = truncateRunes(summary+" — "+detail, 240)
			}
			out = append(out, taskIntelItem{
				ID:        id,
				Kind:      kind,
				State:     state,
				Summary:   dispSum,
				Coords:    extractHexCoords(combined),
				SymNames:  extractSymNames(combined),
				TextLower: strings.ToLower(combined),
			})
		}
		_ = rows.Close()
	}
	return out
}

func (d *DB) loadSortedFuncIndex(taskID, artifactID int64) ([]lightFuncRow, error) {
	rows, err := d.Query(`
SELECT id, name, demangled_name, section, va, rva, file_offset, size, has_pseudo, has_disasm, is_lib
FROM (
    SELECT s.id,
           COALESCE(NULLIF(ov.name, ''), s.name) AS name,
           COALESCE(NULLIF(ov.demangled_name, ''), COALESCE(s.demangled_name,'')) AS demangled_name,
           COALESCE(NULLIF(ov.section, ''), COALESCE(s.section,'')) AS section,
           s.va,
           COALESCE(ov.rva, s.rva) AS rva,
           COALESCE(ov.file_offset, s.file_offset) AS file_offset,
           CASE WHEN COALESCE(ov.size, 0) > 0 THEN ov.size ELSE s.size END AS size,
           (COALESCE(NULLIF(ov.pseudocode, ''), s.pseudocode) <> '') AS has_pseudo,
           (COALESCE(NULLIF(ov.disasm, ''), s.disasm) <> '') AS has_disasm,
           COALESCE((s.attrs->>'is_lib')::boolean, false) AS is_lib
    FROM re_symbols s
    LEFT JOIN re_task_symbol_overrides ov
           ON $2 > 0 AND ov.task_id = $2 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
    WHERE s.artifact_id = $1 AND COALESCE(NULLIF(ov.kind, ''), s.kind) = 'function' AND s.va IS NOT NULL
    UNION ALL
    SELECT (-ov.va) AS id,
           ov.name,
           ov.demangled_name,
           ov.section,
           ov.va,
           ov.rva,
           ov.file_offset,
           ov.size,
           (ov.pseudocode <> '') AS has_pseudo,
           (ov.disasm <> '') AS has_disasm,
           false AS is_lib
    FROM re_task_symbol_overrides ov
    WHERE $2 > 0 AND ov.task_id = $2 AND ov.artifact_id = $1
      AND COALESCE(NULLIF(ov.kind, ''), 'function') = 'function'
      AND ov.va > 0
      AND NOT EXISTS (
        SELECT 1 FROM re_symbols s2 WHERE s2.artifact_id = ov.artifact_id AND s2.va = ov.va
      )
) merged
ORDER BY va ASC, id ASC`, artifactID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]lightFuncRow, 0, 1024)
	for rows.Next() {
		var r lightFuncRow
		var va, sz int64
		var rva, foff sql.NullInt64
		if err := rows.Scan(&r.ID, &r.Name, &r.DemangledName, &r.Section, &va, &rva, &foff, &sz, &r.HasPseudocode, &r.HasDisasm, &r.IsLib); err != nil {
			return nil, err
		}
		r.VA = uint64(va)
		r.RVA = nullInt64ToUint64Ptr(rva)
		r.FileOffset = nullInt64ToUint64Ptr(foff)
		if sz > 0 {
			r.Size = uint64(sz)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) loadPseudocodeForSymbolIDs(taskID, artifactID int64, selected map[int64]*lightFuncRow) map[int64]string {
	out := make(map[int64]string, len(selected))
	if len(selected) == 0 {
		return out
	}
	ids := make([]int64, 0, len(selected))
	taskOnlyVAs := make([]int64, 0)
	for id, fn := range selected {
		if !fn.HasPseudocode {
			continue
		}
		if id > 0 {
			ids = append(ids, id)
		} else if id < 0 && taskID > 0 {
			taskOnlyVAs = append(taskOnlyVAs, int64(fn.VA))
		}
	}
	if len(ids) > 0 {
		var sb strings.Builder
		sb.WriteString(`SELECT s.id, left(COALESCE(NULLIF(ov.pseudocode, ''), s.pseudocode), 24000) FROM re_symbols s LEFT JOIN re_task_symbol_overrides ov ON $2 > 0 AND ov.task_id = $2 AND ov.artifact_id = s.artifact_id AND ov.va = s.va WHERE s.artifact_id = $1 AND s.id IN (`)
		args := make([]any, 0, len(ids)+2)
		args = append(args, artifactID, taskID)
		for i, id := range ids {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, "$%d", i+3)
			args = append(args, id)
		}
		sb.WriteByte(')')
		if rows, err := d.Query(sb.String(), args...); err == nil {
			for rows.Next() {
				var id int64
				var code string
				if rows.Scan(&id, &code) == nil {
					out[id] = code
				}
			}
			_ = rows.Close()
		}
	}
	if len(taskOnlyVAs) > 0 && taskID > 0 {
		var sb strings.Builder
		sb.WriteString(`SELECT (-va), left(pseudocode, 24000) FROM re_task_symbol_overrides WHERE task_id = $1 AND artifact_id = $2 AND va IN (`)
		args := make([]any, 0, len(taskOnlyVAs)+2)
		args = append(args, taskID, artifactID)
		for i, va := range taskOnlyVAs {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, "$%d", i+3)
			args = append(args, va)
		}
		sb.WriteByte(')')
		if rows, err := d.Query(sb.String(), args...); err == nil {
			for rows.Next() {
				var id int64
				var code string
				if rows.Scan(&id, &code) == nil {
					out[id] = code
				}
			}
			_ = rows.Close()
		}
	}
	return out
}

func extractHexCoords(s string) []uint64 {
	matches := reHexCoordPattern.FindAllStringSubmatch(s, 40)
	var out []uint64
	seen := make(map[uint64]bool)
	for _, m := range matches {
		v, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil || v < 0x100 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func extractSymNames(s string) []string {
	matches := reSubNamePattern.FindAllString(s, 30)
	var out []string
	seen := make(map[string]bool)
	for _, m := range matches {
		lm := strings.ToLower(m)
		if !seen[lm] {
			seen[lm] = true
			out = append(out, m)
		}
	}
	return out
}

func readPrintableStringAtVA(raw []byte, am *re.AddressMap, va uint64) string {
	if len(raw) == 0 || am == nil {
		return ""
	}
	tr, err := am.Translate(re.AddrVA, va, 1)
	if err != nil || tr.FileOffset == nil {
		return ""
	}
	off := *tr.FileOffset
	if off >= uint64(len(raw)) {
		return ""
	}
	maxEnd := off + 72
	if maxEnd > uint64(len(raw)) {
		maxEnd = uint64(len(raw))
	}
	var buf []byte
	for i := off; i < maxEnd; i++ {
		b := raw[i]
		if b == 0 || b == '\r' || b == '\n' {
			break
		}
		if b < 0x20 || b > 0x7E {
			break
		}
		buf = append(buf, b)
	}
	if len(buf) < 4 {
		return ""
	}
	s := trimConcatenatedRodataString(string(buf))
	if !isGraphWorthyStringLiteral(s) {
		return ""
	}
	return s
}

func trimConcatenatedRodataString(s string) string {
	s = strings.TrimSpace(s)
	// Rust & Go .rodata string tables pack non-null-terminated slices back-to-back
	// (e.g. "plugin:neon|eplugin:path|basename..."). Split before a repeated URI/scheme marker.
	for _, marker := range []string{"plugin:", "http://", "https://", "tauri://", "ws://", "wss://"} {
		if idx := strings.Index(s, marker); idx == 0 {
			if next := strings.Index(s[len(marker):], marker); next > 0 {
				return s[:len(marker)+next]
			}
		}
	}
	return s
}

func isGraphWorthyStringLiteral(s string) bool {
	if !isInterestingStringLiteral(s) {
		return false
	}
	// Reject packed symbol/keyword tables without spaces (e.g. "neonwebmUndoRedoalsejoinuuid...")
	if len(s) >= 24 && !strings.ContainsAny(s, " /:\\|._-=") {
		return false
	}
	// Reject packed Rust/Go adjacent slices that have 3+ internal lowercase->Uppercase jumps
	if len(s) >= 20 {
		camelJumps := 0
		for i := 1; i < len(s); i++ {
			if s[i-1] >= 'a' && s[i-1] <= 'z' && s[i] >= 'A' && s[i] <= 'Z' {
				camelJumps++
			}
		}
		if camelJumps >= 3 || strings.Count(s, "deny-") >= 2 {
			return false
		}
	}
	// Reject generic Rust/CRT panic boilerplate as standalone string nodes
	sl := strings.ToLower(s)
	if strings.Contains(sl, "std::process::exit") || strings.Contains(sl, "stack backtrace") || strings.Contains(sl, "/dev/null") {
		return false
	}
	return true
}

// isCRTBoilerplateFunc identifies compiler/CRT runtime startup, GS cookie, SEH, and
// exit boilerplate across MSVC, MinGW, glibc, and Apple toolchains so they are classified
// as native_lib ("crt") and kept out of Key paths by default.
func isCRTBoilerplateFunc(name, demangled string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	dl := strings.ToLower(strings.TrimSpace(demangled))
	switch nl {
	case "start", "_start", "_entry", "entry", "frame_dummy",
		"__libc_csu_init", "__libc_csu_fini", "deregister_tm_clones", "register_tm_clones",
		"__do_global_dtors_aux", "__do_global_ctors_aux",
		"__security_check_cookie", "__security_init_cookie",
		"__report_gsfailure", "__report_securityfailure", "__raise_securityfailure",
		"capture_previous_context", "capture_current_context",
		"_onexit", "atexit", "terminate", "_cexit", "_c_exit",
		"__c_specific_handler", "__current_exception", "__current_exception_context",
		"_seh_filter_exe", "_seh_filter_dll", "_set_app_type", "__setusermatherr",
		"_configure_narrow_argv", "_configure_wide_argv",
		"_initialize_narrow_environment", "_initialize_wide_environment",
		"_get_initial_narrow_environment", "_get_initial_wide_environment",
		"usermatherrorfunction", "_get_startup_file_mode", "_get_startup_argv_mode",
		"__p___argc", "__p___argv", "__p___wargv",
		"_register_thread_local_exe_atexit_callback",
		"_guard_check_icall_nop", "_guard_dispatch_icall_nop",
		"maincrtstartup", "wmaincrtstartup", "winmaincrtstartup", "wwinmaincrtstartup",
		"dllmaincrtstartup", "__tmaincrtstartup":
		return true
	}
	for _, pfx := range []string{
		"__scrt_", "__security_", "__report_", "__raise_security",
		"_rtc_", "__acrt_", "__vcrt_", "_initterm", "_guard_check_", "_guard_dispatch_",
		"pre_c_initialization", "pre_cpp_initialization", "post_pgo_initialization",
		"?pre_c_initialization", "?pre_cpp_initialization", "?post_pgo_initialization",
		"?__scrt_",
	} {
		if strings.HasPrefix(nl, pfx) || (dl != "" && strings.HasPrefix(dl, pfx)) {
			return true
		}
	}
	return false
}

// classifyFunctionOrigin separates Author/Application code ("user") from Static Native
// Runtime/Framework Libraries ("native_lib") and PLT/Import Thunks ("dynamic_api").
func classifyFunctionOrigin(name, demangled, section string, size uint64, isEntry bool, role string, apis, strs []string, pseudocode string) string {
	secLower := strings.ToLower(strings.TrimSpace(section))
	nl := strings.ToLower(strings.TrimSpace(name))

	if strings.HasPrefix(secLower, ".plt") || secLower == "extern" || secLower == ".idata" ||
		strings.HasPrefix(nl, "__imp_") || strings.HasPrefix(nl, "_imp_") || strings.HasPrefix(nl, "j_") {
		return "dynamic_api"
	}
	if isCRTBoilerplateFunc(name, demangled) {
		return "native_lib"
	}
	if isEntry || nl == "main" || nl == "_main" || strings.Contains(nl, "winmain") || strings.Contains(nl, "dllmain") {
		return "user"
	}

	// Check demangled / symbol namespaces for C++/Rust/Go/CRT libraries
	if isKnownLibNamespace(name, demangled) {
		return "native_lib"
	}

	// Structural & semantic classification for stripped binaries.
	// Note: size == 0 means unknown/unspecified size (e.g. manual symbol imports), NOT a tiny thunk.
	if role == "Refcount / Cleanup" || (size > 0 && size <= 36) {
		return "native_lib"
	}
	joinedStrs := strings.ToLower(strings.Join(strs, " "))
	if strings.Contains(joinedStrs, "std::process::exit") ||
		strings.Contains(joinedStrs, "stack backtrace") ||
		strings.Contains(joinedStrs, "/rustc/") ||
		strings.Contains(joinedStrs, "cargo/registry") ||
		strings.Contains(joinedStrs, "called `option::unwrap()`") {
		return "native_lib"
	}

	// Thin wrapper / framework glue around GTK/WebKit/GLib signals without custom app route strings
	if role == "WebView / GUI Bridge" && !strings.Contains(joinedStrs, "plugin:") {
		gtkWebkitCalls := 0
		for _, a := range apis {
			al := strings.ToLower(a)
			if strings.HasPrefix(al, "webkit_") || strings.HasPrefix(al, "gtk_") || strings.HasPrefix(al, "g_signal_") || strings.HasPrefix(al, "g_object_") {
				gtkWebkitCalls++
			}
		}
		if gtkWebkitCalls >= 1 {
			return "native_lib"
		}
	}

	return "user"
}

func isLowSignalBoilerplateAPI(apiName string) bool {
	switch strings.ToLower(strings.TrimSpace(apiName)) {
	case "free", "malloc", "calloc", "realloc", "cfree", "posix_memalign", "aligned_alloc",
		"memcpy", "memmove", "memset", "memcmp", "bcmp", "bzero",
		"strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strchr", "strrchr",
		"abort", "exit", "_exit", "__cxa_atexit", "__stack_chk_fail", "_unwind_resume", "__errno_location",
		"g_object_ref", "g_object_unref", "g_free", "g_malloc", "g_malloc0",
		"g_type_check_instance_cast", "g_quark_from_string", "g_value_set_boolean", "g_value_take_object",
		"g_object_get_type", "webkit_web_view_get_type", "webkit_user_content_manager_get_type",
		"pthread_self", "pthread_mutex_lock", "pthread_mutex_unlock",
		"pthread_getattr_np", "pthread_attr_getstack", "pthread_attr_destroy",
		"sysconf", "getpid", "close":
		return true
	}
	return false
}

func inferFunctionRole(name string, size uint64, isEntry bool, outDegree int, apis, strs []string, pseudocode string) string {
	nl := strings.ToLower(name)
	if isEntry || nl == "main" || nl == "_main" || nl == "start" || nl == "_start" || strings.Contains(nl, "winmain") || strings.Contains(nl, "dllmain") {
		return "Entry / Bootstrap"
	}
	joined := strings.ToLower(name + " " + strings.Join(apis, " ") + " " + strings.Join(strs, " "))
	switch {
	case strings.Contains(joined, "plugin:") || strings.Contains(joined, "script-message") || strings.Contains(joined, "invoke") || strings.Contains(joined, "ioctl"):
		return "IPC / Command Router"
	case strings.Contains(joined, "webkit") || strings.Contains(joined, "gtk") || strings.Contains(joined, "g_signal") || strings.Contains(joined, "webview") || strings.Contains(joined, "sdl"):
		return "WebView / GUI Bridge"
	case strings.Contains(joined, "crypt") || strings.Contains(joined, "aes") || strings.Contains(joined, "sha256") || strings.Contains(joined, "chacha") || strings.Contains(joined, "cipher"):
		return "Crypto / Hash"
	case strings.Contains(joined, "socket") || strings.Contains(joined, "http") || strings.Contains(joined, "curl") || strings.Contains(joined, "winhttp") || strings.Contains(joined, "connect"):
		return "Network / Protocol"
	case strings.Contains(joined, "json") || strings.Contains(joined, "serde") || strings.Contains(joined, "brotli") || strings.Contains(joined, "utf8"):
		return "Parser / Serializer"
	case strings.Contains(joined, "ptrace") || strings.Contains(joined, "debugger") || strings.Contains(joined, "virtualprotect") || strings.Contains(joined, "mprotect"):
		return "Memory / Anti-Analysis"
	case outDegree >= 18 || size >= 16384:
		return "Core Dispatcher"
	case size <= 48 && (strings.Contains(pseudocode, "free(") || strings.Contains(pseudocode, "--")):
		return "Refcount / Cleanup"
	default:
		return "Application Logic"
	}
}

func isKnownLibNamespace(name, demangled string) bool {
	combinedSym := strings.ToLower(strings.TrimSpace(name)) + " " + strings.ToLower(strings.TrimSpace(demangled))
	for _, libPrefix := range []string{
		"std::", "core::", "alloc::", "tokio::", "serde", "tauri::", "wry::", "tao::",
		"glib::", "gio::", "gtk::", "webkit", "v8::", "hyper::", "reqwest::", " futures",
		"rust_begin_unwind", "__rust_", "_zn3std", "_zn4core", "_zn5alloc",
		"__libc_", "_dl_", "__pthread_", "__gi_", "_unwind_", "__cxa_",
		"runtime.", "reflect.", "syscall.", "sync.", "fmt.", "__scrt_", "__security_",
	} {
		if strings.Contains(combinedSym, libPrefix) {
			return true
		}
	}
	return false
}

// promoteAnnotatedSmallUserFunc restores "user" origin when a small (<= 36 B) custom helper
// was heuristically bucketed into "native_lib" without any observed library/CRT ownership
// and an analyst explicitly annotated or renamed it.
func promoteAnnotatedSmallUserFunc(originClass, libOwner, origReason, name, demangled string, annotated bool) string {
	if originClass != "native_lib" || !annotated {
		return originClass
	}
	if libOwner != "" || origReason != "" {
		return originClass
	}
	if isCRTBoilerplateFunc(name, demangled) || isKnownLibNamespace(name, demangled) {
		return originClass
	}
	return "user"
}

func synthesizeFunctionSummary(name string, va, size uint64, role string, apis, strs []string, outDeg, inDeg int) string {
	var parts []string
	if size > 0 {
		parts = append(parts, fmt.Sprintf("%s @ VA 0x%x (%d B)", role, va, size))
	} else {
		parts = append(parts, fmt.Sprintf("%s @ VA 0x%x", role, va))
	}
	if len(apis) > 0 {
		limit := min(len(apis), 4)
		parts = append(parts, "calls API: "+strings.Join(apis[:limit], ", "))
	}
	if len(strs) > 0 {
		limit := min(len(strs), 3)
		quoted := make([]string, 0, limit)
		for _, s := range strs[:limit] {
			quoted = append(quoted, fmt.Sprintf("%q", truncateRunes(s, 28)))
		}
		parts = append(parts, "refs: "+strings.Join(quoted, ", "))
	}
	if inDeg > 0 || outDeg > 0 {
		parts = append(parts, fmt.Sprintf("%d callers · %d callees", inDeg, outDeg))
	}
	return strings.Join(parts, " · ")
}

func classifyAPICategory(apiName string) string {
	l := strings.ToLower(apiName)
	switch {
	case strings.Contains(l, "signal") || strings.Contains(l, "ipc") || strings.Contains(l, "dbus") || strings.Contains(l, "message"):
		return "IPC / Signal API"
	case strings.Contains(l, "webkit") || strings.Contains(l, "gtk") || strings.Contains(l, "gdk") || strings.Contains(l, "sdl") || strings.Contains(l, "window"):
		return "GUI / WebView API"
	case strings.Contains(l, "crypt") || strings.Contains(l, "aes") || strings.Contains(l, "sha") || strings.Contains(l, "evp_") || strings.Contains(l, "hmac"):
		return "Crypto API"
	case strings.Contains(l, "socket") || strings.Contains(l, "http") || strings.Contains(l, "send") || strings.Contains(l, "recv") || strings.Contains(l, "connect") || strings.Contains(l, "curl") || strings.Contains(l, "inet"):
		return "Network API"
	case strings.Contains(l, "file") || strings.Contains(l, "open") || strings.Contains(l, "read") || strings.Contains(l, "write") || strings.Contains(l, "download"):
		return "File / IO API"
	case strings.Contains(l, "alloc") || strings.Contains(l, "free") || strings.Contains(l, "mmap") || strings.Contains(l, "mprotect") || strings.Contains(l, "heap"):
		return "Memory API"
	case strings.Contains(l, "thread") || strings.Contains(l, "mutex") || strings.Contains(l, "process") || strings.Contains(l, "fork") || strings.Contains(l, "exec") || strings.Contains(l, "dlopen") || strings.Contains(l, "loadlibrary"):
		return "Process / Thread API"
	default:
		return "Runtime / OS API"
	}
}

func classifyStringRole(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "plugin:") || strings.Contains(l, "://") || strings.HasPrefix(l, "/api"):
		return "IPC Route / URI"
	case strings.Contains(l, "flag") || strings.Contains(l, "ctf") || strings.Contains(l, "key") || strings.Contains(l, "secret") || strings.Contains(l, "pass"):
		return "Key / Flag Signal"
	case strings.Contains(l, "signal") || strings.Contains(l, "message") || strings.Contains(l, "finished") || strings.Contains(l, "state"):
		return "State / Signal Name"
	default:
		return "String Constant"
	}
}

func cleanImportSymbolName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "__imp_")
	s = strings.TrimPrefix(s, "_imp_")
	s = strings.TrimPrefix(s, "j_")
	if idx := strings.IndexByte(s, '@'); idx > 0 {
		s = s[:idx]
	}
	return s
}

func isInterestingStringLiteral(s string) bool {
	if len(s) < 4 || len(s) > 80 {
		return false
	}
	if strings.ContainsAny(s, "\r\n") {
		return false
	}
	// Reject broken C pseudocode fragments accidentally captured between quotes
	if strings.Contains(s, ");") || strings.Contains(s, ") {") || strings.Contains(s, "sub_") {
		return false
	}
	// Skip pure formatting placeholders
	if s == "%s" || s == "%d" || s == "%x" || s == "\\n" {
		return false
	}
	hasAlpha := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasAlpha = true
		}
	}
	return hasAlpha
}

func isNoiseCKeyword(ident string) bool {
	switch strings.ToLower(ident) {
	case "if", "for", "while", "switch", "return", "sizeof", "alignof",
		"lobyte", "hibyte", "loword", "hiword", "lodword", "hidword",
		"byte1", "byte2", "byte3", "byte4", "byte5", "byte6", "sbyte1",
		"word1", "word2", "dword1", "qword", "coerced_double", "__fastfail":
		return true
	}
	return strings.HasPrefix(strings.ToLower(ident), "sub_") || strings.HasPrefix(strings.ToLower(ident), "unk_")
}

func sanitizeNodeKey(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 32; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func absDiffU64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

var wellKnownAPINames = []string{
	"__libc_start_main", "g_signal_connect_data", "webkit_download_get_destination",
	"webkit_web_view_new", "webkit_user_content_manager_register_script_message_handler",
	"dlopen", "dlsym", "mmap", "mprotect", "ptrace", "fork", "execve", "system", "popen",
	"socket", "connect", "send", "recv", "sendto", "recvfrom", "getaddrinfo",
	"fopen", "open", "read", "write", "getenv", "pthread_create",
	"VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "VirtualFree",
	"CreateProcessW", "CreateProcessA", "CreateThread", "CreateRemoteThread", "OpenProcess",
	"WriteProcessMemory", "ReadProcessMemory", "ResumeThread", "SuspendThread",
	"GetThreadContext", "SetThreadContext", "SetThreadDescription", "QueueUserAPC",
	"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
	"GetModuleHandleA", "GetModuleHandleW", "GetProcAddress",
	"IsDebuggerPresent", "CheckRemoteDebuggerPresent",
	"NtQueryInformationProcess", "NtQuerySystemInformation", "NtSetInformationThread",
	"NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory",
	"NtCreateThreadEx", "NtUnmapViewOfSection", "NtReadFile", "NtCreateFile",
	"LdrLoadDll", "LdrGetProcedureAddress", "RtlDecompressBuffer", "RtlMoveMemory",
	"CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "DeleteFileA", "DeleteFileW",
	"CreateNamedPipeA", "CreateNamedPipeW", "ConnectNamedPipe", "WaitNamedPipeA", "WaitNamedPipeW",
	"RegisterClassExA", "RegisterClassExW", "CreateWindowExA", "CreateWindowExW",
	"DefWindowProcA", "DefWindowProcW", "SendMessageA", "SendMessageW", "PostMessageA", "PostMessageW",
	"GetProcessTimes", "GetSystemTimeAsFileTime", "GetTickCount64", "QueryPerformanceCounter",
	"OpenClipboard", "GetClipboardData", "SetWindowsHookExA", "SetWindowsHookExW",
	"FindResourceA", "FindResourceW", "LoadResource", "LockResource", "SizeofResource",
	"GetVolumeInformationA", "GetVolumeInformationW", "GetTempPathA", "GetTempPathW",
	"RegOpenKeyExA", "RegOpenKeyExW", "RegQueryValueExA", "RegQueryValueExW", "RegSetValueExA", "RegSetValueExW",
	"ShellExecuteA", "ShellExecuteW", "SHGetFolderPathA", "SHGetFolderPathW",
	"WSAStartup", "WSASocketA", "WSASocketW",
	"WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpReceiveResponse",
	"InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "URLDownloadToFileA", "URLDownloadToFileW",
	"CryptAcquireContextA", "CryptAcquireContextW", "CryptCreateHash", "CryptHashData", "CryptDeriveKey",
	"CryptDecrypt", "CryptEncrypt", "BCryptOpenAlgorithmProvider", "BCryptGenerateSymmetricKey",
	"BCryptDecrypt", "BCryptEncrypt", "BCryptHashData",
	"EVP_DecryptInit_ex", "EVP_EncryptInit_ex", "EVP_DigestInit_ex",
}

var wellKnownProseAPISet = func() map[string]string {
	// Case-sensitive exact lookup for unambiguous API names in prose comments/annotations.
	// Deliberately excludes short lowercase English verbs (open/read/write/send/recv/connect/fork/system/socket).
	skipProse := map[string]bool{
		"open": true, "read": true, "write": true, "send": true, "recv": true,
		"connect": true, "fork": true, "system": true, "socket": true, "fopen": true, "popen": true,
	}
	m := make(map[string]string, len(wellKnownAPINames))
	for _, name := range wellKnownAPINames {
		if skipProse[name] {
			continue
		}
		m[name] = name
	}
	return m
}()

func isKnownDLLOrLibName(mod string) bool {
	ml := strings.ToLower(strings.TrimSpace(mod))
	for _, suf := range []string{".dll", ".so", ".dylib", ".sys", ".exe", ".ocx", ".drv"} {
		if strings.HasSuffix(ml, suf) && len(ml) > len(suf)+1 {
			return true
		}
	}
	switch ml {
	case "ntdll", "kernel32", "kernelbase", "user32", "advapi32", "ws2_32",
		"winhttp", "wininet", "crypt32", "bcrypt", "ncrypt", "cryptsp", "rsaenh",
		"ucrtbase", "msvcrt", "vcruntime140", "msvcp140",
		"libc", "libm", "libdl", "libpthread", "libcrypto", "libssl", "libsystem",
		"shell32", "ole32", "oleaut32", "gdi32", "shlwapi", "psapi", "dbghelp",
		"iphlpapi", "secur32", "rpcrt4", "combase", "clr", "coreclr", "mscoree",
		"winmm", "version", "setupapi", "netapi32", "dnsapi", "urlmon", "wtsapi32",
		"userenv", "wevtapi", "amsi", "wintrust", "foundation", "corefoundation", "security":
		return true
	}
	return false
}

// extractResolvedAPIsFromText extracts dynamically resolved API references from analyst/agent
// comments and annotations (e.g. "ucrtbase!strlen", "NtSetInformationThread", "CreateNamedPipeA").
func extractResolvedAPIsFromText(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	add := func(s string) {
		k := strings.ToLower(s)
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	// 1. Explicit module!symbol references (highest fidelity)
	for _, m := range reModSymPat.FindAllStringSubmatch(text, 16) {
		mod, sym := m[1], m[2]
		if isKnownDLLOrLibName(mod) && !isNoiseCKeyword(sym) {
			add(mod + "!" + sym)
		}
	}
	// 2. Unambiguous NT/Win32 API prefixes & A/W-suffixed Win32 APIs
	for _, m := range reDynamicAPITokenPat.FindAllStringSubmatch(text, 24) {
		tok := m[1]
		if !isNoiseCKeyword(tok) {
			add(tok)
		}
	}
	// 3. Exact case-sensitive match against unambiguous well-known OS/crypto APIs
	for _, m := range reWordTokenPat.FindAllStringSubmatch(text, 80) {
		if canon, ok := wellKnownProseAPISet[m[1]]; ok {
			add(canon)
		}
	}
	return out
}

// EnrichRESymbol populates OriginClass, Role, AnalysisState, Annotated, RenamedTo,
// HasPseudocode, and HasDisasm on a single loaded Symbol using task intelligence and code content.
func (d *DB) EnrichRESymbol(taskID int64, art *re.Artifact, s *re.Symbol) {
	if s == nil {
		return
	}
	s.HasPseudocode = strings.TrimSpace(s.Pseudocode) != ""
	s.HasDisasm = strings.TrimSpace(s.Disasm) != ""

	var apis, strs []string
	if s.HasPseudocode {
		for _, m := range reIdentCallPat.FindAllStringSubmatch(s.Pseudocode, 120) {
			ident := m[1]
			if !isNoiseCKeyword(ident) && len(apis) < 12 {
				apis = append(apis, ident)
			}
		}
		for _, sm := range reQuotedStrPat.FindAllStringSubmatch(s.Pseudocode, 40) {
			lit := strings.TrimSpace(sm[1])
			if isInterestingStringLiteral(lit) && len(strs) < 8 {
				strs = append(strs, lit)
			}
		}
	}

	isEntry := false
	if art != nil && s.VA != nil && art.Metadata.EntryPointVA != nil && *s.VA == *art.Metadata.EntryPointVA {
		isEntry = true
	}
	nl := strings.ToLower(s.Name)
	if nl == "main" || nl == "_main" || nl == "start" || nl == "_start" || nl == "winmain" || nl == "dllmain" {
		isEntry = true
	}

	if s.Kind == "import" {
		s.OriginClass = "dynamic_api"
		s.Role = classifyAPICategory(s.Name)
	} else {
		s.Role = inferFunctionRole(s.Name, s.Size, isEntry, 0, apis, strs, s.Pseudocode)
		s.OriginClass = classifyFunctionOrigin(s.Name, s.DemangledName, s.Section, s.Size, isEntry, s.Role, apis, strs, s.Pseudocode)
		if art != nil {
			if cached := re.GetCachedBinaryAttribution(art.SHA256); cached != nil {
				var a re.FuncAttribution
				var ok bool
				if s.ID > 0 {
					a, ok = cached.LookupFuncID(s.ID)
				}
				if !ok && s.VA != nil {
					a, ok = cached.LookupVA(*s.VA)
				}
				if ok {
					if a.OriginClass == "native_lib" || a.OriginClass == "dynamic_api" {
						s.OriginClass = a.OriginClass
						s.LibraryOwner = a.Owner
						s.OriginReason = a.Reason
						s.OriginConfidence = a.Confidence
					} else if a.OriginClass == "user" && a.Reason != "unattributed" {
						s.OriginClass = "user"
						s.LibraryOwner = a.Owner
						s.OriginReason = a.Reason
						s.OriginConfidence = a.Confidence
					} else if a.Confidence != "" {
						s.OriginConfidence = a.Confidence
					}
				}
			}
			s.OriginClass = promoteAnnotatedSmallUserFunc(s.OriginClass, s.LibraryOwner, s.OriginReason, s.Name, s.DemangledName, s.Annotated || s.RenamedTo != "")
		}
	}

	s.AnalysisState = "unexplored"
	if s.HasPseudocode || s.Kind == "import" {
		s.AnalysisState = "decompiled"
	}

	intel := d.collectRETaskIntel(taskID, s.ArtifactID)
	for _, it := range intel {
		matched := it.SymbolID > 0 && it.SymbolID == s.ID
		if !matched && s.Name != "" {
			for _, sn := range it.SymNames {
				if strings.EqualFold(sn, s.Name) {
					matched = true
					break
				}
			}
		}
		if !matched && s.VA != nil {
			sz := max(s.Size, 1)
			for _, c := range it.Coords {
				if c >= *s.VA && c < *s.VA+sz {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		switch it.Kind {
		case "annotation":
			s.Annotated = true
			if it.RenamedTo != "" {
				s.RenamedTo = it.RenamedTo
			}
			if it.Label != "" {
				s.Role = it.Label
			}
			if it.State == "verified" || s.AnalysisState != "verified" {
				s.AnalysisState = "verified"
			}
		case "fact", "finding":
			s.AnalysisState = "verified"
		case "intent":
			if s.AnalysisState != "verified" && (it.State == "running" || it.State == "open") {
				s.AnalysisState = "active"
			}
		}
	}

	// Overlay active task-scoped IDB/Managed rename & comment ops so single-symbol
	// views stay consistent with re_idb_ops even when no separate re_annotations row exists.
	if activeOps, opErr := d.ListActiveREIDBOpsAsc(taskID, s.ArtifactID); opErr == nil && len(activeOps) > 0 {
		for _, op := range activeOps {
			if op.Reverted {
				continue
			}
			matched := (op.SymbolID != nil && *op.SymbolID == s.ID && s.ID > 0) ||
				(s.VA != nil && (op.VA == *s.VA || (op.FuncVA != nil && *op.FuncVA == *s.VA)))
			if !matched {
				continue
			}
			switch op.OpKind {
			case "rename_symbol":
				if nv := strings.TrimSpace(op.NewValue); nv != "" {
					s.RenamedTo = nv
					s.Annotated = true
					s.AnalysisState = "verified"
				}
			case "rename_lvar", "retype_lvar", "retype_symbol", "set_comment":
				s.Annotated = true
				if s.AnalysisState == "" || s.AnalysisState == "unexplored" {
					s.AnalysisState = "verified"
				}
			}
		}
	}
	s.OriginClass = promoteAnnotatedSmallUserFunc(s.OriginClass, s.LibraryOwner, s.OriginReason, s.Name, s.DemangledName, s.Annotated || s.RenamedTo != "")
}

// ListRESymbolsCatalog returns classified, AI-state-enriched functions & symbols for an
// artifact along with exact category counts across the entire binary.
func (d *DB) ListRESymbolsCatalog(taskID, artifactID int64, opts re.SymbolListOptions, rawBlob ...[]byte) ([]re.Symbol, re.SymbolCatalogCounts, error) {
	var counts re.SymbolCatalogCounts
	art, am, err := d.GetTaskArtifact(taskID, artifactID)
	if err != nil {
		return nil, counts, err
	}
	var blob []byte
	if len(rawBlob) > 0 {
		blob = rawBlob[0]
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 300
	} else if limit > 5000 {
		limit = 5000
	}
	offset := opts.Offset
	if offset < 0 {
		offset = 0
	}

	rows, err := d.Query(`
SELECT id, kind, name, demangled_name, section, va, rva, file_offset, size, confidence, source,
       has_pseudo, has_disasm, pseudo_head, is_lib
FROM (
    SELECT s.id,
           COALESCE(NULLIF(ov.kind, ''), s.kind) AS kind,
           COALESCE(NULLIF(ov.name, ''), s.name) AS name,
           COALESCE(NULLIF(ov.demangled_name, ''), COALESCE(s.demangled_name,'')) AS demangled_name,
           COALESCE(NULLIF(ov.section, ''), COALESCE(s.section,'')) AS section,
           s.va,
           COALESCE(ov.rva, s.rva) AS rva,
           COALESCE(ov.file_offset, s.file_offset) AS file_offset,
           CASE WHEN COALESCE(ov.size, 0) > 0 THEN ov.size ELSE s.size END AS size,
           CASE
                WHEN COALESCE(ov.pseudocode, '') <> '' THEN COALESCE(NULLIF(ov.confidence, ''), COALESCE(s.confidence, ''))
                WHEN s.pseudocode <> '' THEN COALESCE(s.confidence, '')
                WHEN COALESCE(ov.disasm, '') <> '' THEN COALESCE(NULLIF(ov.confidence, ''), COALESCE(s.confidence, ''))
                WHEN s.disasm <> '' THEN COALESCE(s.confidence, '')
                ELSE COALESCE(NULLIF(ov.confidence, ''), COALESCE(s.confidence, ''))
           END AS confidence,
           CASE
                WHEN COALESCE(ov.pseudocode, '') <> '' THEN COALESCE(NULLIF(ov.attrs->>'pseudocode_source', ''), NULLIF(ov.source, ''), COALESCE(s.source, ''))
                WHEN s.pseudocode <> '' THEN COALESCE(NULLIF(s.attrs->>'pseudocode_source', ''), COALESCE(s.source, ''))
                WHEN COALESCE(ov.disasm, '') <> '' THEN COALESCE(NULLIF(ov.attrs->>'disasm_source', ''), NULLIF(ov.source, ''), COALESCE(s.source, ''))
                WHEN s.disasm <> '' THEN COALESCE(NULLIF(s.attrs->>'disasm_source', ''), COALESCE(s.source, ''))
                ELSE COALESCE(NULLIF(ov.source, ''), COALESCE(s.source, ''))
           END AS source,
           (COALESCE(NULLIF(ov.pseudocode, ''), s.pseudocode) <> '') AS has_pseudo,
           (COALESCE(NULLIF(ov.disasm, ''), s.disasm) <> '') AS has_disasm,
           CASE WHEN COALESCE(NULLIF(ov.pseudocode, ''), s.pseudocode) <> ''
                THEN left(COALESCE(NULLIF(ov.pseudocode, ''), s.pseudocode), 2400) ELSE '' END AS pseudo_head,
           COALESCE((ov.attrs->>'is_lib')::boolean, (s.attrs->>'is_lib')::boolean, false) AS is_lib
    FROM re_symbols s
    LEFT JOIN re_task_symbol_overrides ov
           ON ov.task_id = $3 AND ov.artifact_id = s.artifact_id AND ov.va = s.va
    WHERE s.artifact_id = $1
    UNION ALL
    SELECT -(1000000000::bigint + ov.id) AS id,
           COALESCE(NULLIF(ov.kind, ''), 'function') AS kind,
           ov.name,
           ov.demangled_name,
           ov.section,
           ov.va,
           ov.rva,
           ov.file_offset,
           ov.size,
           COALESCE(NULLIF(ov.confidence, ''), 'observed') AS confidence,
           CASE
                WHEN ov.pseudocode <> '' THEN COALESCE(NULLIF(ov.attrs->>'pseudocode_source', ''), NULLIF(ov.source, ''), 'ida')
                WHEN ov.disasm <> '' THEN COALESCE(NULLIF(ov.attrs->>'disasm_source', ''), NULLIF(ov.source, ''), 'ida')
                ELSE COALESCE(NULLIF(ov.source, ''), 'ida')
           END AS source,
           (ov.pseudocode <> '') AS has_pseudo,
           (ov.disasm <> '') AS has_disasm,
           CASE WHEN ov.pseudocode <> '' THEN left(ov.pseudocode, 2400) ELSE '' END AS pseudo_head,
           COALESCE((ov.attrs->>'is_lib')::boolean, false) AS is_lib
    FROM re_task_symbol_overrides ov
    WHERE ov.task_id = $3 AND ov.artifact_id = $1
      AND NOT EXISTS (
        SELECT 1 FROM re_symbols s2 WHERE s2.artifact_id = ov.artifact_id AND s2.va = ov.va
      )
) merged
WHERE ($2 = '' OR kind = $2)
ORDER BY va ASC NULLS LAST, id ASC`, artifactID, strings.TrimSpace(opts.Kind), taskID)
	if err != nil {
		return nil, counts, err
	}
	defer rows.Close()

	type catEntry struct {
		sym        re.Symbol
		pseudoHead string
		isEntry    bool
		isLib      bool
	}
	var all []catEntry
	var funcSlices []re.FuncSlice
	hasExplicitImportRows := false
	var epVA uint64
	if art.Metadata.EntryPointVA != nil {
		epVA = *art.Metadata.EntryPointVA
	}

	for rows.Next() {
		var (
			s             re.Symbol
			va, rva, foff sql.NullInt64
			sz            int64
			pHead         string
			isLib         bool
		)
		if err := rows.Scan(&s.ID, &s.Kind, &s.Name, &s.DemangledName, &s.Section,
			&va, &rva, &foff, &sz, &s.Confidence, &s.Source, &s.HasPseudocode, &s.HasDisasm, &pHead, &isLib); err != nil {
			return nil, counts, err
		}
		s.ArtifactID = artifactID
		s.VA = nullInt64ToUint64Ptr(va)
		s.RVA = nullInt64ToUint64Ptr(rva)
		s.FileOffset = nullInt64ToUint64Ptr(foff)
		if sz > 0 {
			s.Size = uint64(sz)
		}
		if s.Kind == "import" {
			hasExplicitImportRows = true
		}
		if s.Kind == "function" && s.VA != nil {
			funcSlices = append(funcSlices, re.FuncSlice{
				ID:            s.ID,
				VA:            *s.VA,
				Size:          s.Size,
				Name:          s.Name,
				DemangledName: s.DemangledName,
				Section:       s.Section,
				IsLib:         isLib,
			})
		}
		nl := strings.ToLower(s.Name)
		isEntry := (s.VA != nil && epVA > 0 && *s.VA == epVA) ||
			nl == "main" || nl == "_main" || nl == "start" || nl == "_start" || nl == "winmain" || nl == "dllmain"
		all = append(all, catEntry{sym: s, pseudoHead: pHead, isEntry: isEntry, isLib: isLib})
	}
	if err := rows.Err(); err != nil {
		return nil, counts, err
	}

	var attrReport *re.BinaryAttributionReport
	if len(funcSlices) > 0 {
		attrReport = re.AnalyzeBinaryLibraryAttribution(art.SHA256, blob, am, art.Metadata, funcSlices)
	}

	// Map task intelligence onto symbols (annotations, facts, findings, active intents)
	intel := d.collectRETaskIntel(taskID, artifactID)
	byIDIdx := make(map[int64]int, len(all))
	byExactVAIdx := make(map[uint64]int, len(all))
	byNameIdx := make(map[string]int, 256)
	for i := range all {
		byIDIdx[all[i].sym.ID] = i
		if all[i].sym.VA != nil {
			if _, exists := byExactVAIdx[*all[i].sym.VA]; !exists {
				byExactVAIdx[*all[i].sym.VA] = i
			}
		}
		nl := strings.ToLower(all[i].sym.Name)
		if _, exists := byNameIdx[nl]; !exists {
			byNameIdx[nl] = i
		}
	}

	applyIntel := func(idx int, it taskIntelItem) {
		s := &all[idx].sym
		switch it.Kind {
		case "annotation":
			s.Annotated = true
			if it.RenamedTo != "" {
				s.RenamedTo = it.RenamedTo
			}
			if it.Label != "" {
				s.Role = it.Label
			}
			if it.State == "verified" || s.AnalysisState != "verified" {
				s.AnalysisState = "verified"
			}
		case "fact", "finding":
			s.AnalysisState = "verified"
		case "intent":
			if s.AnalysisState != "verified" && (it.State == "running" || it.State == "open") {
				s.AnalysisState = "active"
			}
		}
	}

	// Binary search helper on all[] (sorted by VA ASC)
	findIdxByVA := func(addr uint64) int {
		pos := sort.Search(len(all), func(i int) bool {
			if all[i].sym.VA == nil {
				return true
			}
			return *all[i].sym.VA > addr
		})
		for back := pos - 1; back >= 0 && back >= pos-3; back-- {
			v := all[back].sym.VA
			if v == nil {
				continue
			}
			sz := max(all[back].sym.Size, 1)
			if addr >= *v && addr < *v+sz {
				return back
			}
		}
		return -1
	}

	for _, it := range intel {
		if it.SymbolID > 0 {
			if idx, ok := byIDIdx[it.SymbolID]; ok {
				applyIntel(idx, it)
			}
		}
		for _, sname := range it.SymNames {
			if idx, ok := byNameIdx[strings.ToLower(sname)]; ok {
				applyIntel(idx, it)
			}
		}
		for _, coord := range it.Coords {
			if idx := findIdxByVA(coord); idx >= 0 {
				applyIntel(idx, it)
			}
		}
	}

	// Overlay active task-scoped re_idb_ops (rename_symbol, rename_lvar, retype_*, set_comment)
	// so the symbol sidebar, counts, and search immediately reflect deobfuscated class/method names.
	if activeOps, opErr := d.ListActiveREIDBOpsAsc(taskID, artifactID); opErr == nil && len(activeOps) > 0 {
		for _, op := range activeOps {
			if op.Reverted {
				continue
			}
			idx := -1
			if op.SymbolID != nil && *op.SymbolID > 0 {
				if v, ok := byIDIdx[*op.SymbolID]; ok {
					idx = v
				}
			}
			if idx < 0 && op.VA != 0 {
				if v, ok := byExactVAIdx[op.VA]; ok {
					idx = v
				}
			}
			if idx < 0 && op.FuncVA != nil && *op.FuncVA != 0 {
				if v, ok := byExactVAIdx[*op.FuncVA]; ok {
					idx = v
				}
			}
			if idx < 0 {
				if oldN := strings.TrimSpace(op.OldValue); oldN != "" {
					if v, ok := byNameIdx[strings.ToLower(oldN)]; ok {
						idx = v
					}
				}
			}
			if idx < 0 {
				if tgtN := strings.TrimSpace(op.TargetName); tgtN != "" {
					if v, ok := byNameIdx[strings.ToLower(tgtN)]; ok {
						idx = v
					}
				}
			}
			if idx < 0 {
				continue
			}
			s := &all[idx].sym
			switch op.OpKind {
			case "rename_symbol":
				if nv := strings.TrimSpace(op.NewValue); nv != "" {
					s.RenamedTo = nv
					s.Annotated = true
					s.AnalysisState = "verified"
				}
			case "rename_lvar", "retype_lvar", "retype_symbol", "set_comment":
				s.Annotated = true
				if s.AnalysisState == "" || s.AnalysisState == "unexplored" {
					s.AnalysisState = "verified"
				}
			}
		}
	}

	// Synthesize dynamic import entries from artifact metadata if re_symbols only holds functions
	if !hasExplicitImportRows && opts.Kind == "" && len(art.Metadata.Imports) > 0 {
		for idx, imp := range art.Metadata.Imports {
			clean := cleanImportSymbolName(imp.Name)
			if clean == "" {
				continue
			}
			srcLib := imp.Library
			if srcLib == "" {
				srcLib = "dynamic-import"
			}
			all = append(all, catEntry{
				sym: re.Symbol{
					ID:            -100000 - int64(idx),
					ArtifactID:    artifactID,
					Kind:          "import",
					OriginClass:   "dynamic_api",
					Role:          classifyAPICategory(clean),
					AnalysisState: "decompiled",
					Name:          clean,
					RVA:           imp.IAT_RVA,
					Source:        srcLib,
				},
			})
		}
	}

	// Finalize classification + compute exact catalog counts
	importLookup := make(map[string]string, len(art.Metadata.Imports))
	for _, imp := range art.Metadata.Imports {
		c := cleanImportSymbolName(imp.Name)
		if len(c) >= 3 {
			importLookup[strings.ToLower(c)] = c
		}
	}

	for i := range all {
		s := &all[i].sym
		if s.AnalysisState == "" {
			if s.HasPseudocode || s.Kind == "import" {
				s.AnalysisState = "decompiled"
			} else {
				s.AnalysisState = "unexplored"
			}
		}
		if s.OriginClass == "" {
			if s.Kind == "import" {
				s.OriginClass = "dynamic_api"
				if s.Role == "" {
					s.Role = classifyAPICategory(s.Name)
				}
			} else {
				var apis, strs []string
				if all[i].pseudoHead != "" {
					for _, m := range reIdentCallPat.FindAllStringSubmatch(all[i].pseudoHead, 25) {
						if canon, ok := importLookup[strings.ToLower(m[1])]; ok {
							apis = append(apis, canon)
						}
					}
					for _, sm := range reQuotedStrPat.FindAllStringSubmatch(all[i].pseudoHead, 10) {
						if isInterestingStringLiteral(sm[1]) {
							strs = append(strs, sm[1])
						}
					}
				}
				if s.Role == "" {
					s.Role = inferFunctionRole(s.Name, s.Size, all[i].isEntry, 0, apis, strs, all[i].pseudoHead)
				}
				s.OriginClass = classifyFunctionOrigin(s.Name, s.DemangledName, s.Section, s.Size, all[i].isEntry, s.Role, apis, strs, all[i].pseudoHead)
				if attrReport != nil {
					if a, ok := attrReport.LookupFuncID(s.ID); ok {
						if a.OriginClass == "native_lib" || a.OriginClass == "dynamic_api" {
							s.OriginClass = a.OriginClass
							s.LibraryOwner = a.Owner
							s.OriginReason = a.Reason
							s.OriginConfidence = a.Confidence
						} else if a.OriginClass == "user" && a.Reason != "unattributed" {
							s.OriginClass = "user"
							s.LibraryOwner = a.Owner
							s.OriginReason = a.Reason
							s.OriginConfidence = a.Confidence
						} else if a.Confidence != "" {
							s.OriginConfidence = a.Confidence
						}
					}
				}
			}
		}

		counts.Total++
		if s.Annotated || s.AnalysisState == "verified" || s.AnalysisState == "active" {
			counts.Analyzed++
		}
		if s.HasPseudocode {
			counts.Decompiled++
		}
		switch s.OriginClass {
		case "user":
			counts.User++
		case "native_lib":
			counts.NativeLib++
		case "dynamic_api":
			counts.DynamicAPI++
		}
	}

	// Filter by category, query, or exact VA
	cat := strings.ToLower(strings.TrimSpace(opts.Category))
	qLower := strings.ToLower(strings.TrimSpace(opts.Query))
	var parsedQueryVA *uint64
	if strings.HasPrefix(qLower, "0x") {
		if _, v, pErr := re.ParseAddressString(qLower); pErr == nil {
			parsedQueryVA = &v
		}
	}

	filtered := make([]catEntry, 0, min(len(all), limit*2))
	for _, item := range all {
		s := item.sym
		if opts.ExactVA != nil {
			if s.VA == nil {
				continue
			}
			sz := max(s.Size, 1)
			if *opts.ExactVA < *s.VA || *opts.ExactVA >= *s.VA+sz {
				continue
			}
		}
		switch cat {
		case "analyzed":
			if !s.Annotated && s.AnalysisState != "verified" && s.AnalysisState != "active" {
				continue
			}
		case "user":
			if s.OriginClass != "user" {
				continue
			}
		case "native_lib":
			if s.OriginClass != "native_lib" {
				continue
			}
		case "dynamic_api":
			if s.OriginClass != "dynamic_api" {
				continue
			}
		case "decompiled":
			if !s.HasPseudocode {
				continue
			}
		}
		if qLower != "" {
			matched := strings.Contains(strings.ToLower(s.Name), qLower) ||
				strings.Contains(strings.ToLower(s.RenamedTo), qLower) ||
				strings.Contains(strings.ToLower(s.DemangledName), qLower) ||
				strings.Contains(strings.ToLower(s.Role), qLower) ||
				strings.Contains(strings.ToLower(s.LibraryOwner), qLower) ||
				strings.Contains(strings.ToLower(s.Source), qLower)
			if !matched && s.VA != nil {
				vaHex := fmt.Sprintf("0x%x", *s.VA)
				if strings.Contains(vaHex, qLower) {
					matched = true
				} else if parsedQueryVA != nil {
					sz := max(s.Size, 1)
					if *parsedQueryVA >= *s.VA && *parsedQueryVA < *s.VA+sz {
						matched = true
					}
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, item)
	}

	// Sort results
	sortMode := strings.ToLower(strings.TrimSpace(opts.Sort))
	if sortMode == "" {
		sortMode = "priority"
	}
	priorityScore := func(e catEntry) int {
		pts := 0
		if e.sym.Annotated {
			pts += 1000
		}
		if e.sym.AnalysisState == "verified" {
			pts += 600
		} else if e.sym.AnalysisState == "active" {
			pts += 500
		}
		if e.isEntry {
			pts += 400
		}
		if e.sym.OriginClass == "user" {
			pts += 200
		} else if e.sym.OriginClass == "native_lib" {
			pts += 50
		}
		if e.sym.HasPseudocode {
			pts += 100
		}
		if e.sym.Role != "" && e.sym.Role != "Application Logic" && e.sym.Role != "Refcount / Cleanup" && e.sym.OriginClass == "user" {
			pts += 60
		}
		return pts
	}

	switch sortMode {
	case "va":
		// Already ordered by VA ASC (with synthetic imports at end)
	case "size":
		sort.SliceStable(filtered, func(i, j int) bool {
			return filtered[i].sym.Size > filtered[j].sym.Size
		})
	case "name":
		sort.SliceStable(filtered, func(i, j int) bool {
			ni := nzDefault(filtered[i].sym.RenamedTo, filtered[i].sym.Name)
			nj := nzDefault(filtered[j].sym.RenamedTo, filtered[j].sym.Name)
			return strings.ToLower(ni) < strings.ToLower(nj)
		})
	default: // "priority"
		sort.SliceStable(filtered, func(i, j int) bool {
			pi := priorityScore(filtered[i])
			pj := priorityScore(filtered[j])
			if pi != pj {
				return pi > pj
			}
			vi := uint64(0)
			if filtered[i].sym.VA != nil {
				vi = *filtered[i].sym.VA
			}
			vj := uint64(0)
			if filtered[j].sym.VA != nil {
				vj = *filtered[j].sym.VA
			}
			return vi < vj
		})
	}

	counts.Filtered = len(filtered)
	if offset >= len(filtered) {
		return []re.Symbol{}, counts, nil
	}
	page := filtered[offset:]
	if len(page) > limit {
		page = page[:limit]
	}
	out := make([]re.Symbol, len(page))
	for i := range page {
		out[i] = page[i].sym
	}
	return out, counts, nil
}
