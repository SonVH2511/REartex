package server

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/re"
)

// A catalog entry describes an installed application. It has no tool binding,
// command, arguments or execution privileges.
type softwareRecord struct {
	ID       string   `json:"id"`
	Revision string   `json:"revision"`
	Name     string   `json:"name"`
	Category string   `json:"category,omitempty"` // Older inventories used one fixed category.
	Tags     []string `json:"tags,omitempty"`
	Path     string   `json:"path"`
	Version  string   `json:"version"`
	Icon     string   `json:"icon,omitempty"`
}

// Only read the registered Windows program's static display resources. Never
// look through sibling files for unbound applications or run a version command.
type softwareDisplay struct {
	softwareRecord
	FileVersion string `json:"file_version,omitempty"`
	FileIcon    string `json:"file_icon,omitempty"`
}

type softwareInventoryStore struct {
	sync.Mutex
	files map[string]softwareResources
}

type softwareResources struct {
	path           string
	modified, size int64
	version, icon  string
}

func (v softwareRecord) display(cache map[string]softwareResources) softwareDisplay {
	row := softwareDisplay{softwareRecord: v}
	if runtime.GOOS != "windows" || !strings.EqualFold(filepath.Ext(v.Path), ".exe") ||
		!filepath.IsAbs(v.Path) || len(filepath.VolumeName(v.Path)) != 2 || strings.Contains(v.Path[2:], ":") {
		return row
	}
	fi, err := os.Lstat(v.Path)
	if err != nil || !fi.Mode().IsRegular() {
		return row
	}
	res, ok := cache[v.ID]
	if !ok || res.path != v.Path || res.modified != fi.ModTime().UnixNano() || res.size != fi.Size() {
		res = softwareResources{path: v.Path, modified: fi.ModTime().UnixNano(), size: fi.Size()}
		res.version, _ = re.LauncherVersion(v.Path)
		res.icon = pngURI(nativeToolIcon(v.Path))
		cache[v.ID] = res
	}
	row.FileVersion, row.FileIcon = res.version, res.icon
	return row
}

func (v *softwareRecord) migrateCategory() {
	if v.Category == "" {
		return
	}
	if len(v.Tags) == 0 {
		labels := map[string]string{"reverse": "RE", "web": "Web", "forensics": "Forensics", "crypto": "Crypto", "runtime": "Runtime", "other": "Other"}
		if tag := labels[v.Category]; tag != "" {
			v.Tags = []string{tag}
		}
	}
	v.Category = ""
}

func (v *softwareRecord) normalize() bool {
	v.Name = strings.TrimSpace(v.Name)
	v.Version = strings.TrimSpace(v.Version)
	v.Path = strings.TrimSpace(v.Path)
	legacy := v.Category != ""
	v.migrateCategory()
	if legacy && len(v.Tags) == 0 {
		return false
	}
	var tags []string
	for _, tag := range v.Tags {
		tag = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tag), "#"))
		if tag == "" || slices.ContainsFunc(tags, func(t string) bool { return strings.EqualFold(t, tag) }) {
			continue
		}
		if len(tags) >= 12 || utf8.RuneCountInString(tag) > 32 || strings.ContainsAny(tag, ",，\x00\r\n") {
			return false
		}
		tags = append(tags, tag)
	}
	v.Tags = tags
	if v.Name == "" || len(v.Name) > 160 || len(v.Version) > 96 || len(v.Path) > 2048 ||
		!filepath.IsAbs(v.Path) || strings.HasPrefix(filepath.ToSlash(v.Path), "//") ||
		strings.ContainsAny(v.Path+v.Name+v.Version, "\x00\r\n") {
		return false
	}
	v.Path = filepath.Clean(v.Path)
	if v.Icon != "" {
		v.Icon = pngURI(customIconImage(v.Icon))
		if v.Icon == "" {
			return false
		}
	}
	return true
}

func storeSoftware(file string, records []softwareRecord) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), ".inventory-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(records)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), file)
}

func (s *Server) softwareInventory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.m.dir == "" {
		writeErr(w, 503, "software inventory unavailable")
		return
	}
	var req struct {
		Action string         `json:"action"`
		Record softwareRecord `json:"record"`
	}
	if r.Method == http.MethodPost {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 80<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || (req.Action != "remove" && req.Action != "save") ||
			(req.Action == "save" && !req.Record.normalize()) || (req.Action == "remove" && req.Record.ID == "") {
			writeErr(w, 400, "check the name, absolute path and tags (up to 12 tags of 32 characters each)")
			return
		}
	}
	s.inventory.Lock()
	defer s.inventory.Unlock()
	file := filepath.Join(s.m.dir, "tool-inventory.json")
	records := []softwareRecord{}
	if data, err := os.ReadFile(file); err == nil {
		if json.Unmarshal(data, &records) != nil || records == nil {
			writeErr(w, 500, "could not parse software inventory")
			return
		}
	} else if !os.IsNotExist(err) {
		writeErr(w, 500, "could not read software inventory")
		return
	}
	for i := range records {
		records[i].migrateCategory()
	}
	if r.Method == http.MethodPost {
		v := req.Record
		idx := slices.IndexFunc(records, func(item softwareRecord) bool { return item.ID == v.ID })
		if v.ID != "" && (idx < 0 || records[idx].Revision != v.Revision) {
			writeErr(w, 409, "entry changed, refresh and retry")
			return
		}
		if req.Action == "remove" {
			records = slices.Delete(records, idx, idx+1)
		} else {
			v.Revision = rand.Text()
			if idx >= 0 {
				records[idx] = v
			} else {
				if len(records) >= 256 {
					writeErr(w, 400, "software inventory is full")
					return
				}
				v.ID = rand.Text()
				records = append(records, v)
			}
		}
		if err := storeSoftware(file, records); err != nil {
			writeErr(w, 500, "could not save software inventory")
			return
		}
	}
	rows := make([]softwareDisplay, 0, len(records))
	if s.inventory.files == nil || r.URL.Query().Get("refresh") == "1" {
		s.inventory.files = make(map[string]softwareResources)
	}
	if req.Action == "remove" {
		delete(s.inventory.files, req.Record.ID)
	}
	for _, record := range records {
		rows = append(rows, record.display(s.inventory.files))
	}
	writeJSON(w, 200, rows)
}
