package server

import (
	"context"
	"encoding/json"
	"net/http"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/Autumn-27/artex/re"
)

func backendBuild() map[string]any {
	build := map[string]any{"version": BuildVersion, "os": runtime.GOOS, "arch": runtime.GOARCH, "go": runtime.Version()}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				build["revision"] = s.Value
			case "vcs.modified":
				build["modified"] = s.Value == "true"
			}
		}
	}
	return build
}

func (s *Server) reToolchain(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		var req struct {
			re.ToolSelection
			Previous  string `json:"previous"`
			CheckedAt string `json:"checked_at"`
			Action    string `json:"action"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
			writeErr(w, 400, "invalid tool selection")
			return
		}
		switch req.Action {
		case "test":
			result, err := re.TestToolSelection(r.Context(), req.ToolSelection)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			writeJSON(w, 200, result)
			return
		case "apply", "remove":
			if err := re.UpdateToolchain(req.ToolSelection, req.Previous, req.CheckedAt, req.Action == "remove"); err != nil {
				writeErr(w, 409, err.Error())
				return
			}
		default:
			writeErr(w, 400, "expected test, apply or remove")
			return
		}
	}
	writeJSON(w, 200, map[string]any{"tools": re.ListToolchain(ctx, r.URL.Query().Get("refresh") == "1"), "build": backendBuild()})
}
