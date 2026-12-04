package telemetry

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Predefined route labels (C4): raw URL paths and query strings must never
// appear in telemetry, logs, or SSE events.
const (
	RouteOpenAIChat        = "openai_chat"
	RouteOpenAIResponses   = "openai_responses"
	RouteAnthropicMessages = "anthropic_messages"
	RouteGeminiModels      = "gemini_models"
	RouteDashboard         = "dashboard"
	RouteUnknown           = "unknown_route"
)

var allowedRouteLabels = map[string]struct{}{
	RouteOpenAIChat:        {},
	RouteOpenAIResponses:   {},
	RouteAnthropicMessages: {},
	RouteGeminiModels:      {},
	RouteDashboard:         {},
	RouteUnknown:           {},
}

// SanitizeRouteLabel ensures only predefined route labels are recorded (C4).
// Any unrecognized string (such as a raw URL path or query) becomes RouteUnknown.
func SanitizeRouteLabel(label string) string {
	if _, ok := allowedRouteLabels[label]; ok {
		return label
	}
	return RouteUnknown
}

// FindingMeta holds zero-secret metadata about detected findings.
type FindingMeta struct {
	RuleID   string `json:"rule_id"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

// Event is a metadata-only proxy telemetry record. It intentionally has no
// fields for secrets, fragments, headers, raw paths, or query strings.
type Event struct {
	Timestamp  time.Time     `json:"timestamp"`
	RequestID  string        `json:"request_id"`
	Provider   string        `json:"provider"`
	RouteLabel string        `json:"route_label"`
	Action     string        `json:"action"`
	Findings   []FindingMeta `json:"findings,omitempty"`
}

const defaultHubCapacity = 200

// Hub stores recent metadata-only Events in a ring buffer and broadcasts new
// events to SSE subscribers without blocking proxy requests.
type Hub struct {
	mu       sync.Mutex
	buf      []Event
	cap      int
	head     int
	count    int
	nextSub  int
	subs     map[int]chan Event
}

// NewHub creates a telemetry Hub with the given ring buffer capacity.
func NewHub(capacity int) *Hub {
	if capacity <= 0 {
		capacity = defaultHubCapacity
	}
	return &Hub{
		buf:  make([]Event, capacity),
		cap:  capacity,
		subs: make(map[int]chan Event),
	}
}

// Publish records ev in the ring buffer and forwards it to active subscribers.
// RouteLabel is sanitized to guarantee no raw paths or query strings leak.
func (h *Hub) Publish(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ev.RouteLabel = SanitizeRouteLabel(ev.RouteLabel)
	if len(ev.Findings) > 0 {
		ev.Findings = append([]FindingMeta(nil), ev.Findings...)
	}

	h.mu.Lock()
	h.buf[h.head] = ev
	h.head = (h.head + 1) % h.cap
	if h.count < h.cap {
		h.count++
	}
	for _, ch := range h.subs {
		select {
		case ch <- ev:
		default:
			// Drop for slow subscribers so proxy latency is never impacted.
		}
	}
	h.mu.Unlock()
}

// History returns buffered events in chronological order (oldest first).
func (h *Hub) History() []Event {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.count == 0 {
		return nil
	}
	out := make([]Event, h.count)
	start := (h.head - h.count + h.cap) % h.cap
	for i := 0; i < h.count; i++ {
		out[i] = h.buf[(start+i)%h.cap]
	}
	return out
}

// Subscribe registers a live event stream and returns an idempotent unsubscribe func.
func (h *Hub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 32)
	h.mu.Lock()
	id := h.nextSub
	h.nextSub++
	h.subs[id] = ch
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.mu.Lock()
			if c, ok := h.subs[id]; ok {
				delete(h.subs, id)
				close(c)
			}
			h.mu.Unlock()
		})
	}
	return ch, unsub
}

// ServeSSE streams historical and live metadata events over Server-Sent Events.
func (h *Hub) ServeSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	rc := http.NewResponseController(w)
	ch, unsub := h.Subscribe()
	defer unsub()

	for _, ev := range h.History() {
		if err := writeSSEEvent(w, rc, ev); err != nil {
			return
		}
	}
	_ = rc.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if err := writeSSEEvent(w, rc, ev); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}
}

func writeSSEEvent(w http.ResponseWriter, rc *http.ResponseController, ev Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "event: telemetry\ndata: %s\n\n", data); err != nil {
		return err
	}
	return rc.Flush()
}
