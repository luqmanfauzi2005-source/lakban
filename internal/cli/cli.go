package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lakban-dev/lakban/internal/config"
	"github.com/lakban-dev/lakban/internal/dashboard"
	"github.com/lakban-dev/lakban/internal/detector"
	"github.com/lakban-dev/lakban/internal/proxy"
	"github.com/lakban-dev/lakban/internal/telemetry"
	"github.com/lakban-dev/lakban/internal/vault"
)

const defaultConfigFile = "lakban.yaml"
const defaultIgnoreFile = ".lakbanignore"

// Run dispatches the lakban CLI subcommand and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "start":
		return runStart(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: lakban <command> [flags]")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  start   Start the localhost secret-prevention proxy and dashboard")
	fmt.Fprintln(w, "  scan    Scan local files or directories for secrets (zero-secret output)")
	fmt.Fprintln(w, "  init    Create starter lakban.yaml and .lakbanignore without overwriting")
}

func runStart(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cfgPath          string
		modeStr          string
		host             string
		port             int
		rehydrate        bool
		allowRemote      bool
		allowUnknownJSON bool
	)
	fs.StringVar(&cfgPath, "config", defaultConfigFile, "path to YAML config file")
	fs.StringVar(&modeStr, "mode", "", "proxy mode: redact, block, or audit")
	fs.StringVar(&host, "host", "", "listen host (loopback required unless --allow-remote)")
	fs.IntVar(&port, "port", -1, "listen port")
	fs.BoolVar(&rehydrate, "rehydrate", false, "enable opt-in response rehydration")
	fs.BoolVar(&allowRemote, "allow-remote", false, "allow non-loopback host binding (C6)")
	fs.BoolVar(&allowUnknownJSON, "allow-unknown-json", false, "allow unknown JSON endpoints (C1)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	cfg, err := config.Load(cfgPath, setFlags["config"])
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}

	if setFlags["mode"] {
		cfg.Mode = config.Mode(modeStr)
	}
	if setFlags["host"] {
		cfg.Host = host
	}
	if setFlags["port"] {
		cfg.Port = port
	}
	if setFlags["rehydrate"] {
		cfg.Rehydrate = rehydrate
	}
	if setFlags["allow-remote"] {
		cfg.AllowRemote = allowRemote
	}
	if setFlags["allow-unknown-json"] {
		cfg.AllowUnknownJSON = allowUnknownJSON
	}

	if err := config.Validate(cfg); err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 1
	}

	det, err := buildDetector(cfg, defaultIgnoreFile, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "detector error: %v\n", err)
		return 1
	}

	v, err := vault.New(cfg.Rehydrate)
	if err != nil {
		fmt.Fprintf(stderr, "vault error: %v\n", err)
		return 1
	}
	hub := telemetry.NewHub(200)
	dash := dashboard.NewHandler()

	p, err := proxy.New(cfg, det, v, hub, dash)
	if err != nil {
		fmt.Fprintf(stderr, "proxy error: %v\n", err)
		return 1
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(stderr, "listen %s: %v\n", addr, err)
		return 1
	}
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		p.SetListenPort(tcpAddr.Port)
		addr = tcpAddr.String()
	}

	srv := proxy.NewHTTPServer(addr, p)
	fmt.Fprintf(stdout, "lakban listening on http://%s (mode=%s, rehydrate=%v)\n", addr, cfg.Mode, cfg.Rehydrate)
	fmt.Fprintf(stdout, "dashboard: http://%s/_lakban/\n", addr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return 0
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "server error: %v\n", err)
			return 1
		}
		return 0
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cfgPath  string
		maxBytes int64
	)
	fs.StringVar(&cfgPath, "config", defaultConfigFile, "path to YAML config file")
	fs.Int64Var(&maxBytes, "max-bytes", 2*1024*1024, "skip files larger than this size")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	cfg, err := config.Load(cfgPath, setFlags["config"])
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 2
	}

	ignorePath := defaultIgnoreFile
	if info, err := os.Stat(target); err == nil && info.IsDir() {
		cand := filepath.Join(target, defaultIgnoreFile)
		if _, err := os.Stat(cand); err == nil {
			ignorePath = cand
		}
	}

	det, err := buildDetector(cfg, ignorePath, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "detector error: %v\n", err)
		return 2
	}

	gitignore := loadGitignore(target)
	totalFindings := 0

	err = filepath.WalkDir(target, func(path string, d iofs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || matchGitignore(target, path, true, gitignore) {
				return filepath.SkipDir
			}
			return nil
		}
		if matchGitignore(target, path, false, gitignore) {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if isBinaryBytes(data) {
			return nil
		}
		content := string(data)
		findings := det.Scan(content, detector.ScanOptions{})
		for _, f := range findings {
			if detector.ActionFor(config.ModeRedact, f.Severity) == config.ModeAudit {
				continue
			}
			line := 1 + strings.Count(content[:f.Start], "\n")
			totalFindings++
			// Zero-secret output: never print matched text or fragments.
			fmt.Fprintf(stdout, "%s:%d: rule=%s category=%s severity=%s [REDACTED]\n",
				filepath.ToSlash(path), line, f.RuleID, f.Category, f.Severity)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "scan error: %v\n", err)
		return 2
	}

	if totalFindings > 0 {
		fmt.Fprintf(stdout, "found %d potential secret(s)\n", totalFindings)
		return 1
	}
	fmt.Fprintln(stdout, "no secrets found")
	return 0
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}

	cfgFile := filepath.Join(dir, defaultConfigFile)
	ignFile := filepath.Join(dir, defaultIgnoreFile)

	if err := writeIfAbsent(cfgFile, starterConfigYAML, stdout); err != nil {
		fmt.Fprintf(stderr, "init %s: %v\n", cfgFile, err)
		return 1
	}
	if err := writeIfAbsent(ignFile, starterIgnore, stdout); err != nil {
		fmt.Fprintf(stderr, "init %s: %v\n", ignFile, err)
		return 1
	}
	return 0
}

func writeIfAbsent(path, content string, stdout io.Writer) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			fmt.Fprintf(stdout, "skipped %s (already exists)\n", filepath.ToSlash(path))
			return nil
		}
		return err
	}
	defer f.Close()
	if _, err := io.WriteString(f, content); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "created %s\n", filepath.ToSlash(path))
	return nil
}

func buildDetector(cfg *config.Config, ignorePath string, stderr io.Writer) (*detector.Detector, error) {
	var envSecrets []string
	if cfg.Detector.EnvMatching {
		var err error
		envSecrets, err = config.LoadEnvSecrets(cfg.Detector.EnvFiles)
		if err != nil {
			return nil, err
		}
	}

	filePatterns, err := config.LoadIgnorePatterns(ignorePath)
	if err != nil {
		return nil, err
	}
	allPatterns := make([]string, 0, len(cfg.Detector.Allowlist)+len(filePatterns))
	allPatterns = append(allPatterns, cfg.Detector.Allowlist...)
	allPatterns = append(allPatterns, filePatterns...)

	allowRules, warnings, err := config.CompileIgnorePatterns(allPatterns)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}

	return detector.New(cfg.Detector, envSecrets, allowRules)
}

func isBinaryBytes(b []byte) bool {
	n := len(b)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

func loadGitignore(root string) []string {
	giPath := filepath.Join(root, ".gitignore")
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		giPath = filepath.Join(filepath.Dir(root), ".gitignore")
	}
	f, err := os.Open(giPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		patterns = append(patterns, line)
	}
	return patterns
}

func matchGitignore(root, path string, isDir bool, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	base := filepath.Base(path)
	for _, p := range patterns {
		dirOnly := strings.HasSuffix(p, "/")
		pat := strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/")
		if dirOnly && !isDir {
			continue
		}
		if matched, _ := filepath.Match(pat, base); matched {
			return true
		}
		if matched, _ := filepath.Match(pat, rel); matched {
			return true
		}
	}
	return false
}

const starterConfigYAML = `host: 127.0.0.1
port: 8080
mode: redact
rehydrate: false
allow_remote: false
allow_unknown_json_endpoints: false
max_body_bytes: 10485760

providers:
  - name: openai
    prefix: /openai
    upstream: https://api.openai.com
  - name: anthropic
    prefix: /anthropic
    upstream: https://api.anthropic.com
  - name: gemini
    prefix: /gemini
    upstream: https://generativelanguage.googleapis.com

detector:
  env_matching: true
  env_files:
    - .env
    - .env.local
  entropy_threshold: 4.2
  pii_enabled: true
`

const starterIgnore = `# Literal allowlist entries (one per line), or prefix with re: for regex.
# Example:
# re:^sk-test-[0-9]+$
`
