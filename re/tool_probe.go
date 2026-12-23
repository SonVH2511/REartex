package re

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Only supported adapters have a runner. The client cannot supply flags or a
// shell command. A WSL executable is passed as an argument to --exec.
var adapterPrograms = map[string]string{
	"ida": "idat(64)?", "ghidra": "analyzeheadless", "kuna": "kuna", "die": "diec", "jadx": "jadx",
	"ilspy": "dnspy[.]console|ilspycmd", "rizin": "rizin|radare2|r2",
	"llvm-binutils": "(llvm-)?objdump(-[0-9]+)?", "upx": "upx", "yara": "yara|yr",
	"python": "python([0-9]+([.][0-9]+)?)?|py", "sage": "sage", "wsl_python": "python3([.][0-9]+)?",
}

// IsToolAdapter also bounds keys used for host-side display preferences.
func IsToolAdapter(id string) bool {
	_, ok := adapterPrograms[id]
	return ok
}

func (v ToolSelection) validate() error {
	pattern, ok := adapterPrograms[v.Adapter]
	if !ok {
		return errors.New("unknown adapter")
	}
	if strings.TrimSpace(v.Name) == "" || len(v.Name) > 160 {
		return errors.New("enter a display name (up to 160 bytes)")
	}
	if strings.ContainsAny(v.Path, "\x00\r\n\"") {
		return errors.New("enter an executable path without arguments or quotes")
	}
	base := strings.ToLower(filepath.Base(v.Path))
	if v.Distro != "" {
		if runtime.GOOS != "windows" || (v.Adapter != "sage" && v.Adapter != "wsl_python") || !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._ -]*$`).MatchString(v.Distro) || !path.IsAbs(v.Path) {
			return errors.New("enter a WSL distribution and absolute Linux executable path")
		}
		base = path.Base(v.Path)
	} else {
		if v.Adapter == "wsl_python" {
			return errors.New("WSL distribution is required")
		}
		if !filepath.IsAbs(v.Path) || strings.HasPrefix(filepath.ToSlash(v.Path), "//") {
			return errors.New("enter an absolute path on the server")
		}
		if runtime.GOOS == "windows" {
			ext := filepath.Ext(base)
			if ext != ".exe" && !((v.Adapter == "ghidra" || v.Adapter == "jadx") && ext == ".bat") {
				return errors.New("expected a Windows executable")
			}
			base = strings.TrimSuffix(base, ext)
		}
	}
	if matched, _ := regexp.MatchString("^("+pattern+")$", base); !matched {
		return fmt.Errorf("unexpected executable %q for %s", base, v.Adapter)
	}
	return nil
}

var versionPattern = regexp.MustCompile(`\b[0-9]+([.][0-9]+){1,3}\b`)

func probeTool(ctx context.Context, t *ToolTest) error {
	switch t.Adapter {
	case "ida":
		root, err := MkdirScratch("reartex-ida-test-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(root)
		dir := filepath.Join(root, "blobs", "00")
		if err = os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		fixture := filepath.Join(dir, "fixture.dll")
		if err = os.WriteFile(fixture, BuildBenignPE64Fixture(), 0600); err != nil {
			return err
		}
		bundle, err := runIDAWithBinary(ctx, t.Path, fixture, nil, StaticRunOptions{})
		if err != nil {
			return err
		}
		if bundle.ProviderVersion == "" || len(bundle.Symbols) == 0 {
			return errors.New("IDA export missing kernel version or functions")
		}
		t.Version = bundle.ProviderVersion
		t.Detail = "Headless export passed · Hex-Rays unverified"
		for _, symbol := range bundle.Symbols {
			if symbol.Pseudocode != "" {
				t.Detail = "Headless export and Hex-Rays decompilation passed"
				break
			}
		}
		return nil
	case "python", "sage", "wsl_python":
		return probeImports(ctx, t)
	case "ghidra":
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(t.Path), "..", "Ghidra", "application.properties"))
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "application.version=") {
				t.Version = strings.TrimSpace(strings.TrimPrefix(line, "application.version="))
				t.Detail = "Launcher and application metadata found"
				return nil
			}
		}
		return errors.New("missing Ghidra application.version")
	}
	if t.Adapter == "ilspy" && strings.EqualFold(filepath.Base(t.Path), "dnSpy.Console.exe") {
		version, err := LauncherVersion(t.Path)
		if err != nil {
			return fmt.Errorf("dnSpy launcher: %w", err)
		}
		t.Version = version
		t.Detail = "Windows launcher version read from file"
		return nil
	}
	flag := "--version"
	if t.Adapter == "rizin" {
		flag = "-v"
	}
	out, stderr, err := runBoundedCmd(ctx, t.Path, flag)
	if err != nil {
		return fmt.Errorf("version check failed: %w %s", err, trimSnippet(stderr, 200))
	}
	t.Version = versionPattern.FindString(string(out) + "\n" + string(stderr))
	t.Detail = "Version command succeeded"
	return nil
}

// Use the same module list as solver-env. A spec alone doesn't prove that
// native extensions can actually load inside this runtime.
const checkImports = `
import importlib, importlib.metadata, json, sys
packages = []
for name, mod, distributions in ` + solverPackageSpecs + `:
    item = dict(name=name, import_name=mod, installed=False)
    try:
        library = importlib.import_module('sage.all' if mod == 'sage' else mod)
        item.update(installed=True, location=getattr(library, '__file__', '') or '')
        if mod == 'sage':
            from sage.version import version
            item['version'] = version
        else:
            for dist in distributions:
                try:
                    item['version'] = importlib.metadata.version(dist)
                    break
                except importlib.metadata.PackageNotFoundError:
                    pass
            item.setdefault('version', str(getattr(library, '__version__', '')))
    except Exception as exc:
        item['error'] = str(exc)[:180]
    packages.append(item)
print(json.dumps(dict(version=sys.version.split()[0], packages=packages)))
`

func probeImports(ctx context.Context, t *ToolTest) error {
	bin := t.Path
	args := []string{"-B", "-c", checkImports}
	if t.Adapter == "python" {
		args = []string{"-B", "-P", "-c", checkImports}
	}
	if t.Adapter == "sage" {
		args = append([]string{"--python"}, args...)
	}
	if t.Distro != "" {
		bin = "wsl.exe"
		args = append([]string{"-d", t.Distro, "--exec", t.Path}, args...)
	}
	out, stderr, err := runBoundedCmdEnv(ctx, []string{"PYTHONSAFEPATH=1"}, bin, args...)
	if err != nil {
		return fmt.Errorf("interpreter check failed: %w %s", err, trimSnippet(stderr, 300))
	}
	var report struct {
		Version  string                `json:"version"`
		Packages []PythonPackageStatus `json:"packages"`
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if json.Unmarshal([]byte(lines[len(lines)-1]), &report) != nil || report.Version == "" || len(report.Packages) == 0 {
		return errors.New("invalid interpreter report")
	}
	t.Version = report.Version
	t.Packages = report.Packages
	t.Detail = "Python " + report.Version
	if t.Adapter == "sage" {
		for _, pkg := range report.Packages {
			if pkg.Name == "sagemath" && pkg.Installed {
				t.Version = pkg.Version
				return nil
			}
		}
		return errors.New("Sage failed to import sage.all")
	}
	return nil
}
