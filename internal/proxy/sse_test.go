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
	"sync"
	"testing"

	"github.com/lakban-dev/lakban/internal/config"
	"github.com/lakban-dev/lakban/internal/detector"
	"github.com/lakban-dev/lakban/internal/telemetry"
	"github.com/lakban-dev/lakban/internal/vault"
)

func TestWHATWGSSEParserLineEndingsAndFields(t *testing.T) {
	p := &SSEParser{}
	// Mix LF, CRLF, CR (including CR split across Feed calls), comments, multi-line data.
	chunk1 := []byte(": keepalive\r\nevent: delta\nid: 42\nretry: 1000\ndata: line1\rdata: line2\r")
	chunk2 := []byte("\n\ndata: final\r\r")

	evs := append(p.Feed(chunk1), p.Feed(chunk2)...)
	evs = append(evs, p.Flush()...)

	if len(evs) != 2 {
		t.Fatalf("expected 2 events, got %d: %+v", len(evs), evs)
	}
	if evs[0].Event != "delta" || evs[0].ID != "42" || evs[0].Retry != "1000" || evs[0].Data != "line1\nline2" {
		t.Errorf("unexpected event[0]: %+v", evs[0])
	}
	if evs[1].Data != "final" || evs[1].ID != "42" {
		t.Errorf("unexpected event[1]: %+v", evs[1])
	}
}

func newStreamingTestServer(t *testing.T, rehydrate bool, handler http.HandlerFunc) (*httptest.Server, *telemetry.Hub) {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)

	cfg := config.Default()
	cfg.Rehydrate = rehydrate
	cfg.Providers = []config.ProviderConfig{
		{Name: "openai", Prefix: "/openai", Upstream: upstream.URL},
		{Name: "anthropic", Prefix: "/anthropic", Upstream: upstream.URL},
		{Name: "gemini", Prefix: "/gemini", Upstream: upstream.URL},
	}

	det, err := detector.New(cfg.Detector, nil, nil)
	if err != nil {
		t.Fatalf("detector.New: %v", err)
	}
	v, err := vault.New(cfg.Rehydrate)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	hub := telemetry.NewHub(100)
	p, err := New(cfg, det, v, hub, nil)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	port, _ := strconv.Atoi(portStr)
	p.SetListenPort(port)
	return srv, hub
}

func extractPlaceholder(t *testing.T, body string) string {
	t.Helper()
	idx := strings.Index(body, "<<LAKBAN_")
	if idx < 0 {
		t.Fatalf("no placeholder found in upstream body: %s", body)
	}
	end := strings.Index(body[idx:], ">>")
	if end < 0 {
		t.Fatalf("unclosed placeholder in upstream body: %s", body)
	}
	return body[idx : idx+end+2]
}

func TestOpenAIChatStreamingChunkSplitBuffersAndToolCallSafety(t *testing.T) {
	secret := "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
	literal := "<<LAKBAN_deadbeef_99>>"

	srv, hub := newStreamingTestServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ph := extractPlaceholder(t, string(raw))
		mid := len(ph) / 2

		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)

		events := []string{
			// Choice 0 starts placeholder
			`data: {"choices":[{"index":0,"delta":{"content":"key=` + ph[:mid] + `"}}]}`,
			// Choice 1 has an unrelated literal token (separate buffer!)
			`data: {"choices":[{"index":1,"delta":{"content":"lit=` + literal + `"}}]}`,
			// Choice 0 completes placeholder
			`data: {"choices":[{"index":0,"delta":{"content":"` + ph[mid:] + ` done"}}]}`,
			// Tool call arguments containing placeholder must NEVER be rehydrated
			`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"k\":\"` + ph + `\"}"}}]}}]}`,
			`data: [DONE]`,
		}
		for _, ev := range events {
			_, _ = io.WriteString(w, ev+"\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
	})

	reqBody := `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"use ` + secret + `"}]}`
	resp, err := http.Post(srv.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	defer resp.Body.Close()

	outBytes, _ := io.ReadAll(resp.Body)
	out := string(outBytes)

	if !strings.Contains(out, secret) {
		t.Fatalf("expected rehydrated secret in assistant text, got:\n%s", out)
	}
	if !strings.Contains(out, literal) {
		t.Fatalf("expected unrelated literal placeholder untouched, got:\n%s", out)
	}
	// Tool call arguments must still hold the placeholder, not the secret.
	if !strings.Contains(out, `"arguments":"{\"k\":\"<<LAKBAN_`) {
		t.Fatalf("expected tool_calls arguments NOT rehydrated, got:\n%s", out)
	}

	hist := hub.History()
	if len(hist) != 1 || hist[0].RouteLabel != telemetry.RouteOpenAIChat {
		t.Fatalf("unexpected telemetry: %+v", hist)
	}
}

func TestMultiProviderStreamingAndC5GeminiAltSSE(t *testing.T) {
	secret := "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456"

	srv, hub := newStreamingTestServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ph := extractPlaceholder(t, string(raw))
		mid := len(ph) / 2

		w.Header().Set("Content-Type", "text/event-stream")
		switch r.URL.Path {
		case "/v1/responses":
			_, _ = io.WriteString(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"A:"+ph[:mid]+"\"}\n\n")
			_, _ = io.WriteString(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\""+ph[mid:]+"\"}\n\n")
			_, _ = io.WriteString(w, "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\""+ph+"\"}\n\n")
		case "/v1/messages":
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"B:"+ph[:mid]+"\"}}\n\n")
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\""+ph[mid:]+"\"}}\n\n")
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\""+ph+"\"}}\n\n")
		case "/v1beta/models/gemini-2.5-flash:streamGenerateContent":
			// C5: verify alt=sse was forced by proxy while key= query param was preserved.
			if r.URL.Query().Get("alt") != "sse" {
				http.Error(w, "missing alt=sse", http.StatusBadRequest)
				return
			}
			if r.URL.Query().Get("key") != "AIzaSyDummyKeyForTestingOnly12345678901" {
				http.Error(w, "missing key", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, "data: {\"candidates\":[{\"index\":0,\"content\":{\"parts\":[{\"text\":\"C:"+ph+"\"},{\"functionCall\":{\"name\":\"f\",\"args\":{\"k\":\""+ph+"\"}}}]}}]}\n\n")
		default:
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
		}
	})

	cases := []struct {
		name       string
		path       string
		wantRoute  string
		wantPrefix string
	}{
		{"openai_responses", "/openai/v1/responses", telemetry.RouteOpenAIResponses, "A:"},
		{"anthropic_messages", "/anthropic/v1/messages", telemetry.RouteAnthropicMessages, "B:"},
		{"gemini_models", "/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?key=AIzaSyDummyKeyForTestingOnly12345678901", telemetry.RouteGeminiModels, "C:"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"input":"` + secret + `"}`
			resp, err := http.Post(srv.URL+tc.path, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatalf("Post: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			outBytes, _ := io.ReadAll(resp.Body)
			out := string(outBytes)
			if !strings.Contains(out, tc.wantPrefix) || !strings.Contains(out, secret) {
				t.Errorf("expected prefix %q and rehydrated secret in response:\n%s", tc.wantPrefix, out)
			}
			// Tool call / function_call args must still contain placeholder.
			if !strings.Contains(out, "<<LAKBAN_") {
				t.Errorf("expected tool-call placeholder to remain un-rehydrated:\n%s", out)
			}
		})
	}

	hist := hub.History()
	if len(hist) != 3 {
		t.Fatalf("expected 3 telemetry events, got %d", len(hist))
	}
	for i, tc := range cases {
		if hist[i].RouteLabel != tc.wantRoute {
			t.Errorf("hist[%d].RouteLabel = %q, want %q", i, hist[i].RouteLabel, tc.wantRoute)
		}
		evJSON, _ := json.Marshal(hist[i])
		if strings.Contains(string(evJSON), "AIzaSyDummy") || strings.Contains(string(evJSON), secret) {
			t.Fatalf("telemetry leaked secret: %s", evJSON)
		}
	}

	t.Run("gemini_non_sse_rejected", func(t *testing.T) {
		badSrv, _ := newStreamingTestServer(t, true, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}]`)
		})
		resp, err := http.Post(badSrv.URL+"/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?key=AIzaSyDummyKeyForTestingOnly12345678901", "application/json", strings.NewReader(`{"input":"hi"}`))
		if err != nil {
			t.Fatalf("Post: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", resp.StatusCode)
		}
		errBody, _ := io.ReadAll(resp.Body)
		if strings.Contains(string(errBody), "AIzaSyDummy") {
			t.Fatalf("error response leaked query key: %s", errBody)
		}
	})
}

func TestParallelStreamingRequestsScopedIsolation(t *testing.T) {
	srv, _ := newStreamingTestServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ph := extractPlaceholder(t, string(raw))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"index":0,"delta":{"content":"`+ph+`"}}]}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})

	const n = 8
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(id int) {
			defer wg.Done()
			secret := "sk-proj-parallel-secret-" + strconv.Itoa(id) + "-abcdefghijklmnop"
			body := `{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"` + secret + `"}]}`
			resp, err := http.Post(srv.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(body))
			if err != nil {
				t.Errorf("req %d Post: %v", id, err)
				return
			}
			defer resp.Body.Close()
			outBytes, _ := io.ReadAll(resp.Body)
			out := string(outBytes)
			if !strings.Contains(out, secret) {
				t.Errorf("req %d missing own secret in response: %s", id, out)
			}
			for j := 0; j < n; j++ {
				if j == id {
					continue
				}
				other := "sk-proj-parallel-secret-" + strconv.Itoa(j) + "-"
				if strings.Contains(out, other) {
					t.Errorf("req %d leaked secret from req %d: %s", id, j, out)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestNonStreamingRehydrationSkipsToolCalls(t *testing.T) {
	secret := "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
	srv, _ := newStreamingTestServer(t, true, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ph := extractPlaceholder(t, string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"ok `+ph+`","tool_calls":[{"function":{"arguments":"{\"k\":\"`+ph+`\"}"}}]}}]}`)
	})

	body := `{"model":"gpt-4o","messages":[{"role":"user","content":"` + secret + `"}]}`
	resp, err := http.Post(srv.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	defer resp.Body.Close()
	outBytes, _ := io.ReadAll(resp.Body)
	out := string(outBytes)
	if !strings.Contains(out, `"content":"ok `+secret+`"`) {
		t.Errorf("expected assistant content rehydrated, got: %s", out)
	}
	if !strings.Contains(out, `"arguments":"{\"k\":\"<<LAKBAN_`) {
		t.Errorf("expected tool_calls arguments NOT rehydrated, got: %s", out)
	}
}

func TestStreamSSEFlushTrailingPrefix(t *testing.T) {
	v, err := vault.New(true)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}

	cases := []struct {
		name       string
		routeLabel string
		input      string
		wantDelta  string
	}{
		{
			name:       "openai_chat_trailing_lt",
			routeLabel: telemetry.RouteOpenAIChat,
			input:      "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"text <\"}}]}\n\ndata: [DONE]\n\n",
			wantDelta:  `"content":"<"`,
		},
		{
			name:       "openai_responses_partial_prefix",
			routeLabel: telemetry.RouteOpenAIResponses,
			input:      "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"text <<LAKBAN_ab\"}\n\ndata: [DONE]\n\n",
			wantDelta:  `"delta":"<<LAKBAN_ab"`,
		},
		{
			name:       "anthropic_messages_partial_prefix",
			routeLabel: telemetry.RouteAnthropicMessages,
			input:      "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"text <<LAKBAN_ab\"}}\n\ndata: [DONE]\n\n",
			wantDelta:  `"text":"<<LAKBAN_ab"`,
		},
		{
			name:       "gemini_models_trailing_lt_eof",
			routeLabel: telemetry.RouteGeminiModels,
			input:      "data: {\"candidates\":[{\"index\":0,\"content\":{\"parts\":[{\"text\":\"text <\"}]}}]}\n\n",
			wantDelta:  `"text":"<"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc := v.NewScope()
			defer sc.Close()
			var out bytes.Buffer
			if err := StreamSSE(&out, strings.NewReader(tc.input), tc.routeLabel, sc); err != nil {
				t.Fatalf("StreamSSE: %v", err)
			}
			got := out.String()
			if !strings.Contains(got, "text ") {
				t.Errorf("expected prefix text in output:\n%s", got)
			}
			if !strings.Contains(got, tc.wantDelta) {
				t.Errorf("expected flushed trailing delta %s in output:\n%s", tc.wantDelta, got)
			}
		})
	}
}

func FuzzSSEParser(f *testing.F) {
	f.Add([]byte("event: delta\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r\n\r\n"))
	f.Add([]byte(": comment\rdata: line1\ndata: line2\n\ndata: [DONE]\n\n"))
	f.Add([]byte("data: partial"))

	v, err := vault.New(true)
	if err != nil {
		f.Fatalf("vault.New: %v", err)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		p := &SSEParser{}
		mid := len(data) / 2
		_ = p.Feed(data[:mid])
		_ = p.Feed(data[mid:])
		_ = p.Flush()

		sc := v.NewScope()
		defer sc.Close()
		var out bytes.Buffer
		_ = StreamSSE(&out, bytes.NewReader(data), telemetry.RouteOpenAIChat, sc)
	})
}
