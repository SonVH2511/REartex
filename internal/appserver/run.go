// Package appserver hosts the shared REartex HTTP/proxy server entry point used
// by both the standalone CLI binary (cmd/artex) and the unified Windows desktop
// single binary (desktop / REartex.exe --server).
package appserver

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/re"
	"github.com/Autumn-27/artex/server"
)

// ConfigSnapshot is the single startup log line describing the effective
// configuration. It carries no credential material: the DSN is passed through
// config.Redact, and no key or token value is ever included.
type ConfigSnapshot struct {
	Version           string   `json:"version"`
	ConfigFile        string   `json:"config_file"`
	ConfigFileFound   bool     `json:"config_file_found"`
	PGDSN             string   `json:"pg_dsn"`
	PGDSNSource       string   `json:"pg_dsn_source"`
	DataDir           string   `json:"data_dir"`
	SkillDir          string   `json:"skill_dir"`
	KeyDir            string   `json:"key_dir"`
	Addr              string   `json:"addr"`
	Proxy             string   `json:"proxy"`
	NoiseProfile      string   `json:"noise_profile"`
	UntrustedBoundary bool     `json:"untrusted_boundary"`
	TrustedProxies    []string `json:"trusted_proxies"`
}

func logConfigSnapshot(s ConfigSnapshot) {
	b, err := json.Marshal(s)
	if err != nil {
		log.Printf("[config] snapshot unavailable: %v", err)
		return
	}
	log.Printf("[config] snapshot %s", b)
}

const banner = `
    ____  ______            __
   / __ \/ ____/___ ______ / /____  _  __
  / /_/ / __/ / __  / ___// __/ _ \| |/_/
 / _, _/ /___/ /_/ / /   / /_/  __/>  <
/_/ |_/_____/\__,_/_/    \__/\___/_/|_|
`

func printBanner(version, addr string) {
	fmt.Print(banner)
	fmt.Println("  Autonomous Reverse Engineering & Security Console")
	fmt.Printf("  version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// Run parses server flags from args and executes the HTTP API + traffic proxy
// until interrupted by SIGINT/SIGTERM/CTRL_BREAK. It returns the process exit code.
func Run(version string, args []string) int {
	fs := flag.NewFlagSet("reartex", flag.ContinueOnError)
	var (
		addr           = fs.String("addr", "127.0.0.1:8787", "HTTP listen address")
		dataDir        = fs.String("data", filepath.Join(config.BaseDir(), "data"), "runtime data directory: traffic index, task files, transcripts (default: data/ next to the executable)")
		proxy          = fs.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		execUID        = fs.Int("exec-uid", server.DefaultExecUID, "uid that agent processes run as (Bash, shell, custom tools, MCP stdio); -1 turns the drop off")
		execGID        = fs.Int("exec-gid", server.DefaultExecGID, "gid that agent processes run as")
		devNoIsolation = fs.Bool(server.DevNoIsolationFlag, false, "DEVELOPMENT ONLY: on Linux as root, start even when the agent isolation self-test fails; agent processes and file tools may then read the server's keys, config and database credentials")
		showVersion    = fs.Bool("version", false, "print version and exit")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Printf("REartex %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
	}

	server.BuildVersion = version

	printBanner(version, *addr)

	server.StartLogCapture()

	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	_, statErr := os.Stat(cfgPath)
	cfgFound := statErr == nil

	skillDir, err := config.SkillDir()
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if abs, e := filepath.Abs(skillDir); e == nil {
		skillDir = abs
	}
	keyDir := config.KeyDir()
	trusted, err := server.ParseTrustedProxies(os.Getenv("ARTEX_TRUSTED_PROXIES"))
	if err != nil {
		log.Printf("[config] ARTEX_TRUSTED_PROXIES: %v", err)
		return 1
	}
	trustedAddrs := make([]string, 0, len(trusted))
	for _, p := range trusted {
		trustedAddrs = append(trustedAddrs, p.String())
	}

	dsn, dsnSource, dsnErr := config.PostgresDSN()
	if dsnErr != nil {
		dsn, dsnSource = "", "unavailable"
	}
	logConfigSnapshot(ConfigSnapshot{
		Version:           version,
		ConfigFile:        cfgPath,
		ConfigFileFound:   cfgFound,
		PGDSN:             config.Redact(dsn),
		PGDSNSource:       dsnSource,
		DataDir:           *dataDir,
		SkillDir:          skillDir,
		KeyDir:            keyDir,
		Addr:              *addr,
		Proxy:             *proxy,
		NoiseProfile:      egress.ProfileFromEnv().Name,
		UntrustedBoundary: agent.UntrustedBoundaryEnabled(),
		TrustedProxies:    trustedAddrs,
	})

	priv, err := server.ResolveExecPrivilege(*execUID, *execGID, flagWasSet(fs, "exec-uid") || flagWasSet(fs, "exec-gid"))
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if err := server.PrepareExecPrivilege(&priv, *dataDir, config.KeyDir(), config.Path()); err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	if err := server.InstallBashShim(priv); err != nil {
		log.Printf("[config] %v", err)
		return 1
	}
	selfTest := server.IsolationSelfTest(priv, server.IsolationTargets{
		DataDir: *dataDir, KeyDir: keyDir, ConfigPath: cfgPath, SkillDir: skillDir, DSN: dsn,
	})
	isolation, err := server.EnforceIsolation(runtime.GOOS, priv, selfTest, *devNoIsolation)
	if err != nil {
		log.Printf("[config] %v", err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := ShutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Printf("open stores: %v", err)
		return 1
	}
	defer mgr.Close()

	srv := server.New(ctx, mgr, skillDir, *dataDir, keyDir, server.WithSecretScrub(), server.WithTrustedProxies(trusted), server.WithExecPrivilege(priv), server.WithIsolationStatus(isolation))
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	re.SetPoCRenderBaseURL(re.LoopbackBaseURLFromAddr(*addr))

	serveErrCh := make(chan error, 1)
	go func() {
		log.Printf("REartex %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
		}
	}()

	select {
	case err := <-serveErrCh:
		log.Printf("serve: %v", err)
		return 1
	case <-ctx.Done():
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	httpErr := httpSrv.Shutdown(shutdownCtx)
	cancel()
	if httpErr != nil {
		log.Printf("http shutdown: %v", httpErr)
	}
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 15*time.Second)
	drainErr := srv.Wait(drainCtx)
	drainCancel()
	if drainErr != nil {
		log.Printf("task drain: %v", drainErr)
	}
	srv.FlushLLMHealth()
	if httpErr != nil || drainErr != nil {
		return 1
	}
	return 0
}

// ShutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func ShutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
