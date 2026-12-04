package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lakban-dev/lakban/internal/config"
	"github.com/lakban-dev/lakban/internal/detector"
	"github.com/lakban-dev/lakban/internal/telemetry"
	"github.com/lakban-dev/lakban/internal/vault"
)

type testEnv struct {
	proxy     *Proxy
	hub       *telemetry.Hub
	upstream  *httptest.Server
	calls     *atomic.Int32
	lastBody  *atomic.Value
	lastAE    *atomic.Value
	lastCL    *atomic.Value
	server    *httptest.Server
	proxyPort int
}

func newTestEnv(t *testing.T, mutateCfg func(*config.Config)) *testEnv {
	t.Helper()
	var calls atomic.Int32
	var lastBody, lastAE, lastCL atomic.Value
	lastBody.Store("")
	lastAE.Store("")
	lastCL.Store("")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		lastAE.Store(r.Header.Get("Accept-Encoding"))
		lastCL.Store(r.Header.Get("Content-Length"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-test","choices":[{"message":{"content":"ok"}}]}`))
	}))
	t.Cleanup(upstream.Close)

	cfg := config.Default()
	cfg.Providers = []config.ProviderConfig{
		{Name: "openai", Prefix: "/openai", Upstream: upstream.URL},
	}
	if mutateCfg != nil {
		mutateCfg(cfg)
	}

	det, err := detector.New(cfg.Detector, nil, nil)
	if err != nil {
		t.Fatalf("detector.New: %v", err)
	}
	v, err := vault.New(cfg.Rehydrate)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	hub := telemetry.NewHub(50)
	dash := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("dashboard"))
	})

	p, err := New(cfg, det, v, hub, dash)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)

	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	p.SetListenPort(port)

	return &testEnv{
		proxy:     p,
		hub:       hub,
		upstream:  upstream,
		calls:     &calls,
		lastBody:  &lastBody,
		lastAE:    &lastAE,
		lastCL:    &lastCL,
		server:    srv,
		proxyPort: port,
	}
}

func TestC7HostHeaderGuard(t *testing.T) {
	env := newTestEnv(t, nil)

	for _, target := range []string{"/openai/v1/chat/completions", "/_lakban/", "/_lakban/api/events"} {
		req := httptest.NewRequest(http.MethodGet, "http://evil.com:"+strconv.Itoa(env.proxyPort)+target, nil)
		rec := httptest.NewRecorder()
		env.proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s with evil Host: status = %d, want 403", target, rec.Code)
		}
	}
	if env.calls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls, got %d", env.calls.Load())
	}

	// Valid loopback hosts (localhost, [::1]) must pass Host guard to dashboard.
	for _, host := range []string{
		"127.0.0.1:" + strconv.Itoa(env.proxyPort),
		"localhost:" + strconv.Itoa(env.proxyPort),
		"[::1]:" + strconv.Itoa(env.proxyPort),
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/_lakban/", nil)
		rec := httptest.NewRecorder()
		env.proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("valid host %q: status = %d, want 200", host, rec.Code)
		}
	}
}

func TestC1UnknownEndpointRejectedByDefault(t *testing.T) {
	env := newTestEnv(t, nil)
	resp, err := http.Post(env.server.URL+"/openai/v1/files", "application/json", strings.NewReader(`{"file":"ok"}`))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if env.calls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls, got %d", env.calls.Load())
	}

	envAllow := newTestEnv(t, func(c *config.Config) {
		c.AllowUnknownJSON = true
	})
	resp2, err := http.Post(envAllow.server.URL+"/openai/v1/files", "application/json", strings.NewReader(`{"file":"ok"}`))
	if err != nil {
		t.Fatalf("Post allow unknown: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || envAllow.calls.Load() != 1 {
		t.Fatalf("expected 200 and 1 upstream call when AllowUnknownJSON=true, got %d (%d calls)", resp2.StatusCode, envAllow.calls.Load())
	}
}

func TestFailClosedGatekeeperAllModes(t *testing.T) {
	for _, mode := range []config.Mode{config.ModeRedact, config.ModeBlock, config.ModeAudit} {
		t.Run(string(mode), func(t *testing.T) {
			env := newTestEnv(t, func(c *config.Config) {
				c.Mode = mode
				c.MaxBodyBytes = 32
			})

			req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/openai/v1/chat/completions", strings.NewReader(`{"a":1}`))
			req.Header.Set("Content-Encoding", "gzip")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("Do gzip: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Errorf("gzip status = %d, want 415", resp.StatusCode)
			}

			big := `{"msg":"` + strings.Repeat("a", 64) + `"}`
			resp2, err := http.Post(env.server.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(big))
			if err != nil {
				t.Fatalf("Post big: %v", err)
			}
			resp2.Body.Close()
			if resp2.StatusCode != http.StatusRequestEntityTooLarge {
				t.Errorf("big body status = %d, want 413", resp2.StatusCode)
			}

			resp3, err := http.Post(env.server.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(`{"bad":`))
			if err != nil {
				t.Fatalf("Post bad json: %v", err)
			}
			resp3.Body.Close()
			if resp3.StatusCode != http.StatusBadRequest {
				t.Errorf("bad json status = %d, want 400", resp3.StatusCode)
			}

			if env.calls.Load() != 0 {
				t.Fatalf("mode %s: expected 0 upstream calls on gatekeeper failures, got %d", mode, env.calls.Load())
			}
		})
	}
}

func TestC2C3C4RedactPEMEscapesAndZeroSecretTelemetry(t *testing.T) {
	env := newTestEnv(t, nil)

	syntheticKey := "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
	fullPEM := "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA0000000000000000\\n-----END RSA PRIVATE KEY-----"
	payload := `{"model":"gpt-4o","messages":[{"role":"user","content":"quote \"here\" \u0041 key=` + syntheticKey + ` pem=` + fullPEM + ` email=dev@example.com"}]}`

	req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/openai/v1/chat/completions?key=AIzaSyDummyKeyForTestingOnly12345678901", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "gzip, br")
	req.Header.Set("Authorization", "Bearer sk-upstream-auth-header-secret-0000")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if env.calls.Load() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", env.calls.Load())
	}

	// C2: Accept-Encoding stripped, Content-Length matches actual forwarded body.
	if ae := env.lastAE.Load().(string); ae != "" {
		t.Errorf("expected Accept-Encoding stripped, got %q", ae)
	}
	upstreamBody := env.lastBody.Load().(string)
	if cl := env.lastCL.Load().(string); cl != strconv.Itoa(len(upstreamBody)) {
		t.Errorf("Content-Length = %q, want %d", cl, len(upstreamBody))
	}

	// C3: Valid JSON, secrets absent, escapes intact, H4 low-severity email kept.
	if !json.Valid([]byte(upstreamBody)) {
		t.Fatalf("upstream body is not valid JSON: %s", upstreamBody)
	}
	if strings.Contains(upstreamBody, syntheticKey) || strings.Contains(upstreamBody, "MIIEowIBAAKCAQEA") {
		t.Fatalf("secret leaked to upstream body: %s", upstreamBody)
	}
	if !strings.Contains(upstreamBody, `<<LAKBAN_`) || !strings.Contains(upstreamBody, "dev@example.com") {
		t.Fatalf("expected placeholder and low-severity email in upstream body: %s", upstreamBody)
	}

	// C4: Zero-secret telemetry (no raw path, no query secret, no auth header, no API key).
	hist := env.hub.History()
	if len(hist) != 1 {
		t.Fatalf("expected 1 telemetry event, got %d", len(hist))
	}
	evBytes, _ := json.Marshal(hist[0])
	evJSON := string(evBytes)
	if hist[0].RouteLabel != telemetry.RouteOpenAIChat {
		t.Errorf("RouteLabel = %q, want %q", hist[0].RouteLabel, telemetry.RouteOpenAIChat)
	}
	for _, forbidden := range []string{syntheticKey, "AIzaSyDummy", "sk-upstream-auth", "/openai/v1/chat/completions"} {
		if strings.Contains(evJSON, forbidden) {
			t.Fatalf("telemetry leaked %q: %s", forbidden, evJSON)
		}
	}
}

func TestTruncatedPEMRejectedInRedactAndBlock(t *testing.T) {
	trunc := `{"messages":[{"role":"user","content":"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI0000000000"}]}`
	for _, mode := range []config.Mode{config.ModeRedact, config.ModeBlock} {
		env := newTestEnv(t, func(c *config.Config) {
			c.Mode = mode
		})
		resp, err := http.Post(env.server.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(trunc))
		if err != nil {
			t.Fatalf("Post: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("mode %s truncated PEM status = %d, want 400", mode, resp.StatusCode)
		}
		if env.calls.Load() != 0 {
			t.Errorf("mode %s: expected 0 upstream calls for truncated PEM", mode)
		}
	}
}

func TestAuditModeForwardsOriginalBytes(t *testing.T) {
	env := newTestEnv(t, func(c *config.Config) {
		c.Mode = config.ModeAudit
	})
	orig := `{  "model": "gpt-4o",  "content": "sk-proj-abcdefghijklmnopqrstuvwxyz123456" }`
	resp, err := http.Post(env.server.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(orig))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := env.lastBody.Load().(string); got != orig {
		t.Fatalf("audit mode altered body:\n  got:  %q\n  want: %q", got, orig)
	}
}

func TestC4UpstreamErrorHandlerSanitized(t *testing.T) {
	env := newTestEnv(t, nil)
	env.upstream.Close() // Force connection refused.

	resp, err := http.Post(env.server.URL+"/openai/v1/chat/completions?key=AIzaSyDummyKeyForTestingOnly12345678901", "application/json", strings.NewReader(`{"model":"gpt-4o"}`))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if strings.Contains(string(body), "AIzaSyDummy") || strings.Contains(string(body), "/openai/v1/chat") {
		t.Fatalf("error response leaked path/query: %s", body)
	}
	if !strings.Contains(string(body), telemetry.RouteOpenAIChat) {
		t.Fatalf("expected sanitized route label in error response: %s", body)
	}
}

func TestNewHTTPServerTimeouts(t *testing.T) {
	srv := NewHTTPServer("127.0.0.1:0", http.NewServeMux())
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Errorf("WriteTimeout = %v, want 0 for SSE streaming", srv.WriteTimeout)
	}
}

func FuzzRedactJSON(f *testing.F) {
	f.Add([]byte(`{"msg":"hello \"world\"\n\u0041"}`))
	f.Add([]byte(`{"key":"sk-proj-abcdefghijklmnopqrstuvwxyz123456","n":12345678901234567890}`))
	f.Add([]byte(`{"inline_data":{"data":"aGVsbG8gd29ybGQgdGhpcyBpcyBhIHZlcnkgbG9uZyBiYXNlNjQgc3RyaW5n"}}`))
	f.Add([]byte(`not json`))

	det, err := detector.New(config.Default().Detector, nil, nil)
	if err != nil {
		f.Fatalf("detector.New: %v", err)
	}
	v, err := vault.New(false)
	if err != nil {
		f.Fatalf("vault.New: %v", err)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		sc := v.NewScope()
		defer sc.Close()
		res, err := InspectAndRedactJSON(data, det, sc, config.ModeRedact)
		if err != nil {
			return
		}
		if !json.Valid(res.Body) {
			t.Fatalf("InspectAndRedactJSON produced invalid JSON from %q: %q", data, res.Body)
		}
		_ = bytes.Contains(res.Body, []byte("<<LAKBAN_"))
	})
}
