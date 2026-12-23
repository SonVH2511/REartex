package re

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DeobfKitsInfo describes an optional host-local deobfuscation/devirtualization
// toolkit directory (e.g. gitignored `deobf-kits/` with an `INDEX.md` catalog).
// On public installations without local kits, Available is false and callers
// omit any mention cleanly.
type DeobfKitsInfo struct {
	Available bool     `json:"available"`
	Dir       string   `json:"dir,omitempty"`
	IndexPath string   `json:"index_path,omitempty"`
	Kits      []string `json:"kits,omitempty"`
}

// Summary returns a concise single-line description suitable for agent prompts
// and handoff payloads, or an empty string when no local kits are installed.
func (d DeobfKitsInfo) Summary() string {
	if !d.Available {
		return ""
	}
	if len(d.Kits) > 0 {
		return fmt.Sprintf("%s (kits: %s; index: %s)", d.Dir, strings.Join(d.Kits, ", "), d.IndexPath)
	}
	return fmt.Sprintf("%s (index: %s)", d.Dir, d.IndexPath)
}

// DetectLocalDeobfKits discovers an optional local deobf-kits directory.
// Resolution order:
//  1. Explicit ARTEX_DEOBF_DIR environment variable (authoritative when set).
//  2. <cwd>/deobf-kits
//  3. <executable_dir>/deobf-kits
//
// A directory qualifies only when it contains a readable INDEX.md file.
func DetectLocalDeobfKits() DeobfKitsInfo {
	if envDir := strings.TrimSpace(os.Getenv("ARTEX_DEOBF_DIR")); envDir != "" {
		return inspectDeobfKitsDir(envDir)
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		candidates = append(candidates, filepath.Join(cwd, "deobf-kits"))
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		exeDir := filepath.Dir(exe)
		cand := filepath.Join(exeDir, "deobf-kits")
		if len(candidates) == 0 || !strings.EqualFold(candidates[0], cand) {
			candidates = append(candidates, cand)
		}
	}
	for _, cand := range candidates {
		if info := inspectDeobfKitsDir(cand); info.Available {
			return info
		}
	}
	return DeobfKitsInfo{}
}

func inspectDeobfKitsDir(dir string) DeobfKitsInfo {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return DeobfKitsInfo{}
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return DeobfKitsInfo{}
	}
	indexPath := filepath.Join(absDir, "INDEX.md")
	fi, err := os.Stat(indexPath)
	if err != nil || fi.IsDir() {
		return DeobfKitsInfo{}
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return DeobfKitsInfo{}
	}
	var kits []string
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "__") {
			continue
		}
		subEntries, subErr := os.ReadDir(filepath.Join(absDir, name))
		if subErr != nil {
			continue
		}
		hasFile := false
		for _, se := range subEntries {
			if !se.IsDir() && !strings.HasPrefix(se.Name(), ".") {
				hasFile = true
				break
			}
		}
		if hasFile {
			kits = append(kits, name)
		}
	}
	sort.Strings(kits)
	return DeobfKitsInfo{
		Available: true,
		Dir:       absDir,
		IndexPath: indexPath,
		Kits:      kits,
	}
}
