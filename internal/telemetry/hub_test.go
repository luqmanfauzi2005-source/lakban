package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHubRingBufferOrderAndWrap(t *testing.T) {
	h := NewHub(3)
	for i := 1; i <= 5; i++ {
		h.Publish(Event{
			RequestID:  string(rune('0' + i)),
			Provider:   "openai",
			RouteLabel: RouteOpenAIChat,
			Action:     "pass",
		})
	}

	hist := h.History()
	if len(hist) != 3 {
		t.Fatalf("expected 3 events, got %d", len(hist))
	}
	wantIDs := []string{"3", "4", "5"}
	for i, want := range wantIDs {
		if hist[i].RequestID != want {
			t.Errorf("hist[%d].RequestID = %q, want %q", i, hist[i].RequestID, want)
		}
	}
}

func TestHubZeroSecretRouteLabelSanitization(t *testing.T) {
	h := NewHub(10)
	rawSecretQuery := "/gemini/v1beta/models/gemini-2.5-flash:generateContent?key=AIzaSyDummyKeyForTestingOnly12345678901"

	h.Publish(Event{
		RequestID:  "req-1",
		Provider:   "gemini",
		RouteLabel: rawSecretQuery,
		Action:     "redact",
		Findings: []FindingMeta{
			{RuleID: "google-api-key", Category: "api-key", Severity: "critical", Count: 1},
		},
	})

	hist := h.History()
	if len(hist) != 1 {
		t.Fatalf("expected 1 event, got %d", len(hist))
	}
	if hist[0].RouteLabel != RouteUnknown {
		t.Fatalf("expected raw path/query to be sanitized to %q, got %q", RouteUnknown, hist[0].RouteLabel)
	}
}

func TestHubSubscribeAndSSEZeroSecret(t *testing.T) {
	h := NewHub(10)
	h.Publish(Event{
		Timestamp:  time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC),
		RequestID:  "req-hist",
		Provider:   "anthropic",
		RouteLabel: RouteAnthropicMessages,
		Action:     "block",
		Findings: []FindingMeta{
			{RuleID: "openai-api-key", Category: "api-key", Severity: "critical", Count: 1},
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req := httptest.NewRequest(http.MethodGet, "/_lakban/api/events", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		h.ServeSSE(rec, req)
		close(done)
	}()

	// Give ServeSSE a moment to subscribe and flush history, then publish a live event.
	time.Sleep(20 * time.Millisecond)
	h.Publish(Event{
		RequestID:  "req-live",
		Provider:   "openai",
		RouteLabel: "/openai/v1/chat/completions?secret=sk-proj-leak",
		Action:     "redact",
	})
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done

	body := rec.Body.String()
	if !strings.Contains(body, `"request_id":"req-hist"`) {
		t.Errorf("SSE output missing historical event: %s", body)
	}
	if !strings.Contains(body, `"request_id":"req-live"`) {
		t.Errorf("SSE output missing live event: %s", body)
	}
	if strings.Contains(body, "sk-proj-leak") || strings.Contains(body, "/openai/v1/chat") {
		t.Fatalf("SSE output leaked raw path or query secret: %s", body)
	}
}
