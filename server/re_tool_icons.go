package server

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/re"
)

type toolIcon struct {
	Image  string `json:"image,omitempty"`
	Source string `json:"source,omitempty"`
	Custom string `json:"custom,omitempty"`
}

type iconEntry struct {
	stamp string
	icon  toolIcon
}

type toolIconCache struct {
	mu      sync.Mutex
	entries map[string]iconEntry
}

const iconPrefix = "data:image/png;base64,"

// Normalize icons before sending them to the UI. Never return paths, original
// metadata, archive contents or executable resources to the renderer.
func pngURI(im image.Image) string {
	if im == nil {
		return ""
	}
	var buf bytes.Buffer
	if png.Encode(&buf, im) != nil {
		return ""
	}
	return iconPrefix + base64.StdEncoding.EncodeToString(buf.Bytes())
}

func decodeIcon(r io.Reader, maxSide int) image.Image {
	data, err := io.ReadAll(io.LimitReader(r, (512<<10)+1))
	if err != nil || len(data) > 512<<10 {
		return nil
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width > maxSide || cfg.Height > maxSide {
		return nil
	}
	im, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	if cfg.Width <= 96 && cfg.Height <= 96 {
		return im
	}
	// Downsample large application artwork for the small tool list.
	scale := float64(max(cfg.Width, cfg.Height)) / 96
	out := image.NewNRGBA(image.Rect(0, 0, max(1, int(float64(cfg.Width)/scale)), max(1, int(float64(cfg.Height)/scale))))
	for y := 0; y < out.Rect.Dy(); y++ {
		for x := 0; x < out.Rect.Dx(); x++ {
			out.Set(x, y, im.At(int(float64(x)*scale), int(float64(y)*scale)))
		}
	}
	return out
}

func readPNG(path string, maxSide int) image.Image {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	return decodeIcon(f, maxSide)
}

func jarIcon(path, adapter string) image.Image {
	z, err := zip.OpenReader(path)
	if err != nil {
		return nil
	}
	defer z.Close()
	// Only read named PNG entries in memory, never unpack or run a launcher.
	for _, name := range []string{adapter + "-logo-48px.png", adapter + "-logo.png", adapter + ".png", "app-icon.png", "icon.png", "logo.png"} {
		for _, f := range z.File {
			if f.UncompressedSize64 > 512<<10 || !strings.EqualFold(filepath.Base(f.Name), name) {
				continue
			}
			r, err := f.Open()
			if err != nil {
				continue
			}
			img := decodeIcon(r, 512)
			r.Close()
			if img != nil {
				return img
			}
		}
	}
	return nil
}

func iconCandidates(v re.ToolSelection) []string {
	dir, file := filepath.Split(v.Path)
	stem := strings.TrimSuffix(file, filepath.Ext(file))
	paths := []string{v.Path}
	for _, name := range []string{stem, v.Adapter, "app", "icon", "logo"} {
		for _, ext := range []string{".ico", ".png"} {
			paths = append(paths, filepath.Join(dir, name+ext))
		}
	}
	// Several console launchers ship the icon only in the GUI sibling.
	for _, name := range map[string][]string{
		"ida": {"ida64.exe", "ida.exe"}, "ilspy": {"dnSpy.exe", "ILSpy.exe"}, "die": {"die.exe"},
	}[v.Adapter] {
		paths = append(paths, filepath.Join(dir, name))
	}
	if strings.EqualFold(filepath.Ext(file), ".bat") || strings.EqualFold(filepath.Ext(file), ".cmd") {
		paths = append(paths, filepath.Join(dir, stem+".jar"))
		if strings.EqualFold(filepath.Base(filepath.Clean(dir)), "bin") {
			lib := filepath.Join(dir, "..", "lib")
			if entries, err := os.ReadDir(lib); err == nil {
				for _, e := range entries {
					name := strings.ToLower(e.Name())
					if strings.HasPrefix(name, strings.ToLower(stem)+"-") && strings.HasSuffix(name, ".jar") {
						paths = append(paths, filepath.Join(lib, e.Name()))
						if len(paths) >= 16 {
							break
						}
					}
				}
			}
		}
	}
	return paths
}

// Resolve only paths already discovered on this host or successfully tested.
// Keep at most one automatic result per adapter, including negative results.
func (c *toolIconCache) resolve(v re.ToolSelection, refresh bool) toolIcon {
	if v.Distro != "" || !filepath.IsAbs(v.Path) || strings.HasPrefix(filepath.ToSlash(v.Path), "//") {
		return toolIcon{}
	}
	var stamp strings.Builder
	var files []string
	for i, path := range iconCandidates(v) {
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			if i == 0 {
				return toolIcon{}
			}
			continue
		}
		fmt.Fprintf(&stamp, "%q:%d:%d;", path, fi.Size(), fi.ModTime().UnixNano())
		files = append(files, path)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !refresh {
		if prev, ok := c.entries[v.Adapter]; ok && prev.stamp == stamp.String() {
			return prev.icon
		}
	}
	var icon toolIcon
	for i, path := range files {
		source := "folder"
		var img image.Image
		switch strings.ToLower(filepath.Ext(path)) {
		case ".exe", ".ico":
			img = nativeToolIcon(path)
			if i == 0 {
				source = "executable"
			}
		case ".png":
			img = readPNG(path, 512)
		case ".jar":
			img = jarIcon(path, v.Adapter)
			source = "jar"
		}
		if uri := pngURI(img); uri != "" {
			icon = toolIcon{Image: uri, Source: source}
			break
		}
	}
	if c.entries == nil {
		c.entries = make(map[string]iconEntry)
	}
	c.entries[v.Adapter] = iconEntry{stamp.String(), icon}
	return icon
}

func readCustomIcon(dir, id string) string {
	if dir == "" || !re.IsToolAdapter(id) {
		return ""
	}
	return pngURI(readPNG(filepath.Join(dir, "tool-icons", id+".png"), 96))
}

func customIconImage(uri string) image.Image {
	b64, ok := strings.CutPrefix(uri, iconPrefix)
	if !ok {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil
	}
	return decodeIcon(bytes.NewReader(raw), 96)
}

// Icon preferences are independent of tool selection. Changing a picture
// never invokes a provider or invalidates its most recent successful test.
func (s *Server) saveToolIcon(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Adapter string  `json:"adapter"`
		Icon    *string `json:"icon"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req) != nil || req.Icon == nil || !re.IsToolAdapter(req.Adapter) {
		writeErr(w, 400, "invalid tool icon selection")
		return
	}
	if s.m.dir == "" {
		writeErr(w, 503, "tool preferences unavailable")
		return
	}
	dir := filepath.Join(s.m.dir, "tool-icons")
	dest := filepath.Join(dir, req.Adapter+".png")
	var custom string
	if *req.Icon == "" {
		if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
			writeErr(w, 500, "could not reset tool icon")
			return
		}
	} else {
		im := customIconImage(*req.Icon)
		if im == nil {
			writeErr(w, 400, "invalid icon, expected a PNG up to 96 by 96")
			return
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			writeErr(w, 500, "could not create icon folder")
			return
		}
		tmp, err := os.CreateTemp(dir, ".icon-*")
		if err != nil {
			writeErr(w, 500, "could not save icon")
			return
		}
		defer os.Remove(tmp.Name())
		err = png.Encode(tmp, im)
		closeErr := tmp.Close()
		if err != nil || closeErr != nil || os.Rename(tmp.Name(), dest) != nil {
			writeErr(w, 500, "could not save icon")
			return
		}
		custom = pngURI(im)
	}
	writeJSON(w, 200, map[string]string{"custom": custom})
}
