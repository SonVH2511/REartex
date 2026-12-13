package re

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// A saved override belongs to this host. The key is the adapter used by the
// runner. Only a successful server-side test may supply version/package data.
type ToolSelection struct {
	Adapter string `json:"adapter"`
	Name    string `json:"name"`
	Path    string `json:"path"`
	Distro  string `json:"distro,omitempty"`
}

type ToolTest struct {
	ToolSelection
	Version   string                `json:"version,omitempty"`
	CheckedAt string                `json:"checked_at"`
	FileStamp string                `json:"file_stamp,omitempty"`
	Detail    string                `json:"detail,omitempty"`
	Packages  []PythonPackageStatus `json:"packages,omitempty"`
}

type ToolSlot struct {
	Adapter  string         `json:"adapter"`
	Name     string         `json:"name"`
	Detected *ToolSelection `json:"detected,omitempty"`
	LastTest *ToolTest      `json:"last_test,omitempty"`
	Active   *ToolTest      `json:"active,omitempty"`
	Error    string         `json:"error,omitempty"`
	Stale    bool           `json:"stale,omitempty"`
}

var toolchain struct {
	sync.RWMutex
	file   string
	saved  map[string]ToolTest
	tested map[string]ToolTest
}

func toolKey(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	switch id {
	case "ida-import", "idat":
		return "ida"
	case "radare2", "r2":
		return "rizin"
	case "llvm-objdump", "objdump":
		return "llvm-binutils"
	case "diec":
		return "die"
	case "dnspy", "dotnet-decompiler":
		return "ilspy"
	case "yara-x", "yr":
		return "yara"
	}
	return id
}

func selectedTool(id string) (ToolTest, bool) {
	toolchain.RLock()
	defer toolchain.RUnlock()
	v, ok := toolchain.saved[toolKey(id)]
	return v, ok
}

func LoadToolchain(file string) error {
	entries := map[string]ToolTest{}
	data, err := os.ReadFile(file)
	if err == nil {
		if err = json.Unmarshal(data, &entries); err != nil {
			return err
		}
		if entries == nil {
			return errors.New("invalid toolchain file")
		}
		for id, v := range entries {
			if id != v.Adapter || v.validate() != nil {
				return fmt.Errorf("invalid toolchain entry %q", id)
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	toolchain.Lock()
	toolchain.file = file
	toolchain.saved = entries
	toolchain.tested = make(map[string]ToolTest)
	toolchain.Unlock()
	clearSolverCache()
	return nil
}

func clearSolverCache() {
	pyEnvMu.Lock()
	pyEnvReady = false
	pyEnvMu.Unlock()
	altRtMu.Lock()
	altRtProbed = false
	altRtMu.Unlock()
}

func checkToolFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0) {
		return fmt.Errorf("expected an executable file at %s", path)
	}
	return nil
}

func (v ToolSelection) checkPath(ctx context.Context) error {
	if v.Distro == "" {
		return checkToolFile(v.Path)
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, _, err := runBoundedCmd(ctx, "wsl.exe", "-d", v.Distro, "--exec", "/usr/bin/test", "-x", v.Path)
	if err != nil {
		return fmt.Errorf("cannot access %s in WSL %s: %w", v.Path, v.Distro, err)
	}
	return nil
}

func (v ToolSelection) stamp() string {
	if v.Distro != "" {
		return ""
	}
	info, err := os.Stat(v.Path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d-%d", info.Size(), info.ModTime().UnixNano())
}

func (v ToolTest) current() bool {
	return v.Distro != "" || (v.FileStamp != "" && v.FileStamp == v.stamp())
}

func (v ToolTest) runtime() resolvedAltRuntime {
	rt := resolvedAltRuntime{Name: v.Adapter, NativeBin: v.Path, Via: "native"}
	if v.Distro != "" {
		rt.WSL = true
		rt.WSLDistro = v.Distro
		rt.Via = "wsl:" + v.Distro
	}
	for _, pkg := range v.Packages {
		if pkg.Installed {
			rt.Packages = append(rt.Packages, pkg.Name)
		}
	}
	return rt
}

func (rt resolvedAltRuntime) command() string {
	if rt.NativeBin != "" {
		return rt.NativeBin
	}
	if rt.Name == "sage" {
		return "sage"
	}
	return "python3"
}

func latestToolTest(id, path, distro string) (ToolTest, bool) {
	toolchain.RLock()
	test, ok := toolchain.tested[id]
	toolchain.RUnlock()
	return test, ok && test.Path == path && test.Distro == distro && test.current()
}

func ListToolchain(ctx context.Context, refresh bool) []ToolSlot {
	if refresh {
		clearSolverCache()
	}
	var slots []ToolSlot
	add := func(id, name, path, distro string) {
		slot := ToolSlot{Adapter: id, Name: name}
		if path != "" {
			slot.Detected = &ToolSelection{Adapter: id, Name: name, Path: path, Distro: distro}
		}
		if v, ok := selectedTool(id); ok {
			slot.Active = &v
			if err := v.checkPath(ctx); err != nil {
				slot.Error = err.Error()
			} else {
				slot.Stale = !v.current()
			}
			path, distro = v.Path, v.Distro
		}
		if last, ok := latestToolTest(id, path, distro); ok {
			slot.LastTest = &last
			slot.Stale = false
		}
		slots = append(slots, slot)
	}
	for _, d := range DiagnoseEnvironment() {
		if d.ID == "go-native" || d.ID == "sandbox-import" {
			continue
		}
		path, _ := detectProvider(d.ID)
		add(d.ID, d.Name, path, "")
	}
	py, _ := detectPython()
	add("python", "Python", py, "")
	for _, id := range []string{"sage", "wsl_python"} {
		rt, found := detectedRuntime(ctx, id)
		path := ""
		if found {
			path = rt.command()
		}
		add(id, map[string]string{"sage": "SageMath", "wsl_python": "WSL Python"}[id], path, rt.WSLDistro)
	}
	return slots
}

// UpdateToolchain compares the active test ID as well as the draft. A stale
// browser cannot accidentally replace another operator's newer selection.
func UpdateToolchain(v ToolSelection, previous, checkedAt string, remove bool) error {
	toolchain.Lock()
	err := saveSelection(v, previous, checkedAt, remove)
	toolchain.Unlock()
	if err == nil && (v.Adapter == "python" || v.Adapter == "sage" || v.Adapter == "wsl_python") {
		clearSolverCache()
	}
	return err
}

func saveSelection(v ToolSelection, previous, checkedAt string, remove bool) error {
	if toolchain.file == "" {
		return errors.New("toolchain is unavailable")
	}
	old, ok := toolchain.saved[v.Adapter]
	if old.CheckedAt != previous {
		return errors.New("active configuration changed, refresh and retry")
	}
	entries := maps.Clone(toolchain.saved)
	if remove {
		if !ok {
			return errors.New("no saved configuration")
		}
		delete(entries, v.Adapter)
	} else {
		test, found := toolchain.tested[v.Adapter]
		if !found || test.CheckedAt != checkedAt || test.ToolSelection != v || !test.current() {
			return errors.New("test this configuration again before applying")
		}
		entries[v.Adapter] = test
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(toolchain.file), ".toolchain-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), toolchain.file); err != nil {
		return err
	}
	toolchain.saved = entries
	delete(toolchain.tested, v.Adapter)
	return nil
}

func TestToolSelection(ctx context.Context, v ToolSelection) (ToolTest, error) {
	if err := v.validate(); err != nil {
		return ToolTest{}, err
	}
	if v.Distro == "" {
		if err := checkToolFile(v.Path); err != nil {
			return ToolTest{}, err
		}
	}
	test := ToolTest{ToolSelection: v, FileStamp: v.stamp()}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	err := probeTool(ctx, &test)
	if ctx.Err() != nil {
		return ToolTest{}, ctx.Err()
	}
	if err != nil {
		return ToolTest{}, err
	}
	if !test.current() {
		return ToolTest{}, errors.New("executable changed while testing")
	}
	test.CheckedAt = time.Now().UTC().Format(time.RFC3339Nano)
	toolchain.Lock()
	defer toolchain.Unlock()
	if toolchain.tested == nil {
		toolchain.tested = make(map[string]ToolTest)
	}
	toolchain.tested[v.Adapter] = test
	return test, nil
}
