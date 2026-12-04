package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lakban-dev/lakban/internal/config"
	"github.com/lakban-dev/lakban/internal/detector"
	"github.com/lakban-dev/lakban/internal/telemetry"
	"github.com/lakban-dev/lakban/internal/vault"
)

type ctxKey int

const (
	ctxRouteLabel ctxKey = iota + 1
	ctxForwardBody
	ctxUpstreamPath
	ctxVaultScope
)

type providerEntry struct {
	cfg     config.ProviderConfig
	target  *url.URL
	reverse *httputil.ReverseProxy
}

// Proxy is the fail-closed localhost reverse proxy handler.
type Proxy struct {
	cfg        *config.Config
	listenPort atomic.Int64
	det        *detector.Detector
	vault      *vault.Vault
	hub        *telemetry.Hub
	dashboard  http.Handler
	providers  []providerEntry
}

// NewHTTPServer constructs an http.Server configured for proxy + SSE streaming:
// ReadHeaderTimeout is 10s and WriteTimeout is omitted so SSE streams do not time out.
func NewHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// New creates a Proxy handler from a validated config and runtime dependencies.
func New(cfg *config.Config, det *detector.Detector, v *vault.Vault, hub *telemetry.Hub, dashboard http.Handler) (*Proxy, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil config")
	}
	snap := cfg.Snapshot()
	entries := make([]providerEntry, 0, len(snap.Providers))
	for _, p := range snap.Providers {
		u, err := url.Parse(p.Upstream)
		if err != nil {
			return nil, fmt.Errorf("provider %q upstream: %w", p.Name, err)
		}
		rp := buildReverseProxy(u)
		entries = append(entries, providerEntry{
			cfg:     p,
			target:  u,
			reverse: rp,
		})
	}
	// Match longest prefix first.
	sort.Slice(entries, func(i, j int) bool {
		return len(entries[i].cfg.Prefix) > len(entries[j].cfg.Prefix)
	})

	p := &Proxy{
		cfg:       snap,
		det:       det,
		vault:     v,
		hub:       hub,
		dashboard: dashboard,
		providers: entries,
	}
	p.listenPort.Store(int64(snap.Port))
	return p, nil
}

// SetListenPort overrides the expected port for Host header validation (C7),
// useful when binding an ephemeral port (127.0.0.1:0) in tests.
func (p *Proxy) SetListenPort(port int) {
	p.listenPort.Store(int64(port))
}

func buildReverseProxy(target *url.URL) *httputil.ReverseProxy {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// C2: prevent Go's Transport from re-injecting Accept-Encoding: gzip.
	transport.DisableCompression = true

	rp := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host

			if subPath, ok := req.Context().Value(ctxUpstreamPath).(string); ok {
				req.URL.Path = singleJoiningSlash(target.Path, subPath)
				req.URL.RawPath = ""
				// C5: force alt=sse on Gemini streaming requests.
				if rl, _ := req.Context().Value(ctxRouteLabel).(string); rl == telemetry.RouteGeminiModels &&
					strings.Contains(subPath, ":streamGenerateContent") {
					q := req.URL.Query()
					q.Set("alt", "sse")
					req.URL.RawQuery = q.Encode()
				}
			}

			// C2: strip Accept-Encoding so upstream sends uncompressed responses
			// and recompute Content-Length for the inspected/redacted body.
			req.Header.Del("Accept-Encoding")
			if body, ok := req.Context().Value(ctxForwardBody).([]byte); ok {
				req.Body = io.NopCloser(bytes.NewReader(body))
				req.ContentLength = int64(len(body))
				req.Header.Set("Content-Length", strconv.Itoa(len(body)))
				req.GetBody = func() (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader(body)), nil
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			scope, _ := resp.Request.Context().Value(ctxVaultScope).(*vault.Scope)
			if scope == nil || !scope.VaultEnabled() {
				return nil
			}
			routeLabel, _ := resp.Request.Context().Value(ctxRouteLabel).(string)
			ct := strings.ToLower(resp.Header.Get("Content-Type"))

			if strings.HasPrefix(ct, "text/event-stream") {
				origBody := resp.Body
				pr, pw := io.Pipe()
				resp.Body = pr
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
				go func() {
					defer origBody.Close()
					if err := StreamSSE(pw, origBody, routeLabel, scope); err != nil {
						_ = pw.CloseWithError(err)
						return
					}
					_ = pw.Close()
				}()
				return nil
			}

			if strings.Contains(ct, "application/json") {
				// C5: refuse rehydration on Gemini streaming chunked JSON arrays.
				if routeLabel == telemetry.RouteGeminiModels &&
					strings.Contains(resp.Request.URL.Path, ":streamGenerateContent") {
					return fmt.Errorf("gemini streaming requires alt=sse for rehydration")
				}
				const maxRespBytes = 10 * 1024 * 1024
				raw, err := readLimitedBody(resp.Body, maxRespBytes)
				_ = resp.Body.Close()
				if err != nil {
					return err
				}
				out := RehydrateResponseJSON(raw, routeLabel, scope)
				resp.Body = io.NopCloser(bytes.NewReader(out))
				resp.ContentLength = int64(len(out))
				resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
			}
			return nil
		},
		// C4: suppress default net/http/httputil logging that includes raw URLs/queries.
		ErrorLog: log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			routeLabel := telemetry.RouteUnknown
			if rl, ok := r.Context().Value(ctxRouteLabel).(string); ok {
				routeLabel = telemetry.SanitizeRouteLabel(rl)
			}
			writeJSONError(w, http.StatusBadGateway, "upstream_error", "upstream request failed on route "+routeLabel)
		},
	}
	return rp
}

// ServeHTTP enforces middleware order:
// Host-Header Guard (C7) -> Router -> Fail-Closed Gatekeeper -> Detector/Vault -> ReverseProxy.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.allowHost(r.Host) {
		writeJSONError(w, http.StatusForbidden, "forbidden_host", "host header not allowed")
		return
	}

	path := r.URL.Path
	if path == config.ReservedPrefix+"/api/events" {
		if p.hub == nil {
			writeJSONError(w, http.StatusNotFound, "not_found", "telemetry unavailable")
			return
		}
		p.hub.ServeSSE(w, r)
		return
	}
	if path == config.ReservedPrefix || strings.HasPrefix(path, config.ReservedPrefix+"/") {
		if p.dashboard == nil {
			writeJSONError(w, http.StatusNotFound, "not_found", "dashboard unavailable")
			return
		}
		p.dashboard.ServeHTTP(w, r)
		return
	}

	snap := p.cfg.Snapshot()
	reqID := newRequestID()

	prov, subPath, ok := p.matchProvider(path)
	if !ok {
		p.publish(reqID, "unknown", telemetry.RouteUnknown, "block", nil)
		writeJSONError(w, http.StatusForbidden, "unknown_endpoint", "endpoint not allowed")
		return
	}

	routeLabel := classifyRoute(prov.cfg.Name, r.Method, subPath)
	// C1: reject unknown endpoints by default in redact/block modes.
	if routeLabel == telemetry.RouteUnknown &&
		(snap.Mode == config.ModeRedact || snap.Mode == config.ModeBlock) &&
		!snap.AllowUnknownJSON {
		p.publish(reqID, prov.cfg.Name, routeLabel, "block", nil)
		writeJSONError(w, http.StatusForbidden, "unknown_endpoint", "endpoint not allowed")
		return
	}

	// Fail-closed gatekeeper: runs in ALL modes including audit.
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" {
		p.publish(reqID, prov.cfg.Name, routeLabel, "error", nil)
		writeJSONError(w, http.StatusUnsupportedMediaType, "unsupported_encoding", "unsupported Content-Encoding")
		return
	}

	raw, err := readLimitedBody(r.Body, snap.MaxBodyBytes)
	if err != nil {
		p.publish(reqID, prov.cfg.Name, routeLabel, "error", nil)
		writeJSONError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds max_body_bytes")
		return
	}

	var scope *vault.Scope
	if p.vault != nil {
		scope = p.vault.NewScope()
		defer scope.Close()
	}

	res, err := InspectAndRedactJSON(raw, p.det, scope, snap.Mode)
	if err != nil {
		p.publish(reqID, prov.cfg.Name, routeLabel, "error", nil)
		writeJSONError(w, http.StatusBadRequest, "invalid_json", "request body must be valid JSON")
		return
	}

	meta := summarizeFindings(res.Findings)

	// Truncated PEM protection: reject in redact/block modes (0 upstream calls).
	if res.HasTruncatedPEM && (snap.Mode == config.ModeRedact || snap.Mode == config.ModeBlock) {
		p.publish(reqID, prov.cfg.Name, routeLabel, "block", meta)
		writeJSONError(w, http.StatusBadRequest, "truncated_pem", "truncated PEM private key rejected")
		return
	}

	if res.ShouldBlock {
		p.publish(reqID, prov.cfg.Name, routeLabel, "block", meta)
		writeJSONError(w, http.StatusForbidden, "secret_blocked", "request blocked by secret detection policy")
		return
	}

	forwardBody := raw
	action := "pass"
	if snap.Mode == config.ModeAudit {
		if len(res.Findings) > 0 {
			action = "audit"
		}
	} else if res.Redacted {
		forwardBody = res.Body
		action = "redact"
	} else if len(res.Findings) > 0 {
		action = "audit"
	}

	p.publish(reqID, prov.cfg.Name, routeLabel, action, meta)

	ctx := context.WithValue(r.Context(), ctxRouteLabel, routeLabel)
	ctx = context.WithValue(ctx, ctxForwardBody, forwardBody)
	ctx = context.WithValue(ctx, ctxUpstreamPath, subPath)
	ctx = context.WithValue(ctx, ctxVaultScope, scope)
	prov.reverse.ServeHTTP(w, r.WithContext(ctx))
}

func (p *Proxy) allowHost(hostHeader string) bool {
	if p.cfg.AllowRemote {
		return true
	}
	host, port, err := net.SplitHostPort(hostHeader)
	if err != nil {
		return false
	}
	if host != "127.0.0.1" && !strings.EqualFold(host, "localhost") && host != "::1" {
		return false
	}
	if lp := p.listenPort.Load(); lp > 0 {
		return port == strconv.FormatInt(lp, 10)
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}

func (p *Proxy) matchProvider(path string) (providerEntry, string, bool) {
	for _, e := range p.providers {
		if path == e.cfg.Prefix {
			return e, "/", true
		}
		if strings.HasPrefix(path, e.cfg.Prefix+"/") {
			return e, strings.TrimPrefix(path, e.cfg.Prefix), true
		}
	}
	return providerEntry{}, "", false
}

func classifyRoute(providerName, method, subPath string) string {
	if method != http.MethodPost {
		return telemetry.RouteUnknown
	}
	switch providerName {
	case "openai":
		switch subPath {
		case "/v1/chat/completions":
			return telemetry.RouteOpenAIChat
		case "/v1/responses":
			return telemetry.RouteOpenAIResponses
		}
	case "anthropic":
		if subPath == "/v1/messages" {
			return telemetry.RouteAnthropicMessages
		}
	case "gemini":
		if strings.HasPrefix(subPath, "/v1beta/models/") && len(subPath) > len("/v1beta/models/") {
			return telemetry.RouteGeminiModels
		}
	}
	return telemetry.RouteUnknown
}

func readLimitedBody(r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	lr := io.LimitReader(r, limit+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("body exceeds %d bytes", limit)
	}
	return b, nil
}

func summarizeFindings(findings []detector.Finding) []telemetry.FindingMeta {
	if len(findings) == 0 {
		return nil
	}
	type key struct {
		ruleID   string
		category string
		severity string
	}
	counts := make(map[key]int)
	order := make([]key, 0)
	for _, f := range findings {
		k := key{ruleID: f.RuleID, category: f.Category, severity: f.Severity.String()}
		if counts[k] == 0 {
			order = append(order, k)
		}
		counts[k]++
	}
	out := make([]telemetry.FindingMeta, 0, len(order))
	for _, k := range order {
		out = append(out, telemetry.FindingMeta{
			RuleID:   k.ruleID,
			Category: k.category,
			Severity: k.severity,
			Count:    counts[k],
		})
	}
	return out
}

func (p *Proxy) publish(reqID, provider, routeLabel, action string, findings []telemetry.FindingMeta) {
	if p.hub == nil {
		return
	}
	p.hub.Publish(telemetry.Event{
		RequestID:  reqID,
		Provider:   provider,
		RouteLabel: routeLabel,
		Action:     action,
		Findings:   findings,
	})
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
