package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/lakban-dev/lakban/internal/telemetry"
	"github.com/lakban-dev/lakban/internal/vault"
)

// SSEEvent represents a single parsed Server-Sent Events block per the WHATWG spec.
type SSEEvent struct {
	Event string
	Data  string
	ID    string
	Retry string
}

// SSEParser incrementally parses a byte stream according to the WHATWG SSE
// specification (handling LF, CRLF, and CR line endings, multi-line data,
// event/id/retry fields, and comment lines).
type SSEParser struct {
	lineBuf   bytes.Buffer
	prevCR    bool
	eventName string
	dataBuf   bytes.Buffer
	hasData   bool
	lastID    string
	retry     string
}

// Feed consumes a chunk of bytes and returns any complete SSEEvents dispatched
// by blank lines in this chunk.
func (p *SSEParser) Feed(chunk []byte) []SSEEvent {
	var events []SSEEvent
	for i := 0; i < len(chunk); i++ {
		b := chunk[i]
		if p.prevCR {
			p.prevCR = false
			if b == '\n' {
				continue
			}
		}
		if b == '\r' || b == '\n' {
			if b == '\r' {
				p.prevCR = true
			}
			line := p.lineBuf.String()
			p.lineBuf.Reset()
			if ev, ok := p.processLine(line); ok {
				events = append(events, ev)
			}
			continue
		}
		p.lineBuf.WriteByte(b)
	}
	return events
}

// Flush processes any trailing buffered line at EOF. Per WHATWG, an incomplete
// event without a trailing blank line is not dispatched, so Flush returns nil
// unless a blank line was already seen.
func (p *SSEParser) Flush() []SSEEvent {
	if p.lineBuf.Len() > 0 {
		line := p.lineBuf.String()
		p.lineBuf.Reset()
		if ev, ok := p.processLine(line); ok {
			return []SSEEvent{ev}
		}
	}
	return nil
}

func (p *SSEParser) processLine(line string) (SSEEvent, bool) {
	if line == "" {
		if !p.hasData && p.eventName == "" && p.retry == "" {
			return SSEEvent{}, false
		}
		data := p.dataBuf.String()
		data = strings.TrimSuffix(data, "\n")
		ev := SSEEvent{
			Event: p.eventName,
			Data:  data,
			ID:    p.lastID,
			Retry: p.retry,
		}
		p.eventName = ""
		p.dataBuf.Reset()
		p.hasData = false
		p.retry = ""
		return ev, true
	}
	if line[0] == ':' {
		return SSEEvent{}, false
	}
	field, value, hasColon := strings.Cut(line, ":")
	if hasColon && strings.HasPrefix(value, " ") {
		value = value[1:]
	}
	switch field {
	case "event":
		p.eventName = value
	case "data":
		p.hasData = true
		p.dataBuf.WriteString(value)
		p.dataBuf.WriteByte('\n')
	case "id":
		if !strings.ContainsRune(value, 0) {
			p.lastID = value
		}
	case "retry":
		p.retry = value
	}
	return SSEEvent{}, false
}

// StreamSSE forwards parsed SSE events with per-output buffered rehydration
// restricted to assistant text fields when scope is non-nil.
func StreamSSE(w io.Writer, r io.Reader, routeLabel string, scope *vault.Scope) error {
	var rc *http.ResponseController
	if rw, ok := w.(http.ResponseWriter); ok {
		rc = http.NewResponseController(rw)
	}

	parser := &SSEParser{}
	buffers := make(map[string]string)
	meta := make(map[string]outputMeta)
	buf := make([]byte, 4096)

	for {
		n, err := r.Read(buf)
		if n > 0 {
			for _, ev := range parser.Feed(buf[:n]) {
				if err := handleSSEEvent(w, rc, ev, routeLabel, scope, buffers, meta); err != nil {
					return err
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
	}

	for _, ev := range parser.Flush() {
		if err := handleSSEEvent(w, rc, ev, routeLabel, scope, buffers, meta); err != nil {
			return err
		}
	}
	return flushPendingBuffers(w, rc, routeLabel, scope, buffers, meta)
}

type outputMeta struct {
	routeLabel string
	indexA     int
	indexB     int
}

func handleSSEEvent(
	w io.Writer,
	rc *http.ResponseController,
	ev SSEEvent,
	routeLabel string,
	scope *vault.Scope,
	buffers map[string]string,
	meta map[string]outputMeta,
) error {
	if scope != nil && scope.VaultEnabled() {
		if ev.Data == "[DONE]" {
			if err := flushPendingBuffers(w, rc, routeLabel, scope, buffers, meta); err != nil {
				return err
			}
		} else if ev.Data != "" {
			ev.Data = rehydrateSSEPayload(ev.Event, ev.Data, routeLabel, scope, buffers, meta)
		}
	}
	return writeFormattedSSE(w, rc, ev)
}

func writeFormattedSSE(w io.Writer, rc *http.ResponseController, ev SSEEvent) error {
	var b strings.Builder
	if ev.Event != "" {
		b.WriteString("event: ")
		b.WriteString(ev.Event)
		b.WriteByte('\n')
	}
	if ev.ID != "" {
		b.WriteString("id: ")
		b.WriteString(ev.ID)
		b.WriteByte('\n')
	}
	if ev.Retry != "" {
		b.WriteString("retry: ")
		b.WriteString(ev.Retry)
		b.WriteByte('\n')
	}
	for _, line := range strings.Split(ev.Data, "\n") {
		b.WriteString("data: ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	if rc != nil {
		_ = rc.Flush()
	}
	return nil
}

func flushPendingBuffers(
	w io.Writer,
	rc *http.ResponseController,
	routeLabel string,
	scope *vault.Scope,
	buffers map[string]string,
	meta map[string]outputMeta,
) error {
	if scope == nil || !scope.VaultEnabled() {
		return nil
	}
	keys := make([]string, 0, len(buffers))
	for k, pending := range buffers {
		if pending != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) > 1 {
		sort.Strings(keys)
	}
	for _, key := range keys {
		text := scope.Rehydrate(buffers[key])
		buffers[key] = ""
		m := meta[key]
		if data := buildFlushDeltaJSON(m, text); data != "" {
			if err := writeFormattedSSE(w, rc, SSEEvent{Data: data}); err != nil {
				return err
			}
		}
	}
	return nil
}

func buildFlushDeltaJSON(m outputMeta, text string) string {
	var payload any
	switch m.routeLabel {
	case telemetry.RouteOpenAIChat:
		payload = map[string]any{
			"choices": []any{
				map[string]any{
					"index": m.indexA,
					"delta": map[string]any{"content": text},
				},
			},
		}
	case telemetry.RouteOpenAIResponses:
		payload = map[string]any{
			"type":          "response.output_text.delta",
			"output_index":  m.indexA,
			"content_index": m.indexB,
			"delta":         text,
		}
	case telemetry.RouteAnthropicMessages:
		payload = map[string]any{
			"type":  "content_block_delta",
			"index": m.indexA,
			"delta": map[string]any{"type": "text_delta", "text": text},
		}
	case telemetry.RouteGeminiModels:
		payload = map[string]any{
			"candidates": []any{
				map[string]any{
					"index":   m.indexA,
					"content": map[string]any{"parts": []any{map[string]any{"text": text}}},
				},
			},
		}
	default:
		return ""
	}
	b, err := marshalNoEscape(payload)
	if err != nil {
		return ""
	}
	return string(b)
}

// rehydrateChunkedText appends delta to buffers[key], rehydrates any complete
// placeholders, holds back a trailing incomplete placeholder prefix (e.g.
// "<<LAKBAN_ab"), and returns the safe text to emit now.
func rehydrateChunkedText(key, delta string, scope *vault.Scope, buffers map[string]string) string {
	combined := scope.Rehydrate(buffers[key] + delta)
	holdIdx := trailingPlaceholderPrefix(combined)
	if holdIdx >= 0 {
		buffers[key] = combined[holdIdx:]
		return combined[:holdIdx]
	}
	buffers[key] = ""
	return combined
}

// trailingPlaceholderPrefix returns the index of a trailing incomplete
// "<<LAKBAN_<hmac8>_<idx>>>" prefix, or -1 if none.
func trailingPlaceholderPrefix(s string) int {
	const prefix = "<<LAKBAN_"
	const maxPlaceholderLen = 40

	if strings.HasSuffix(s, "<") && (len(s) < 2 || s[len(s)-2] != '<') {
		return len(s) - 1
	}
	idx := strings.LastIndex(s, "<<")
	if idx < 0 {
		return -1
	}
	tail := s[idx:]
	if len(tail) > maxPlaceholderLen || strings.Contains(tail, ">>") {
		return -1
	}
	if (len(tail) < len(prefix) && strings.HasPrefix(prefix, tail)) || strings.HasPrefix(tail, prefix) {
		return idx
	}
	return -1
}

func rehydrateSSEPayload(
	eventName string,
	rawData string,
	routeLabel string,
	scope *vault.Scope,
	buffers map[string]string,
	meta map[string]outputMeta,
) string {
	dec := json.NewDecoder(strings.NewReader(rawData))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return rawData
	}

	changed := false
	switch routeLabel {
	case telemetry.RouteOpenAIChat:
		choices, _ := obj["choices"].([]any)
		for i, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			idx := jsonInt(cm["index"], i)
			delta, ok := cm["delta"].(map[string]any)
			if !ok {
				continue
			}
			if content, ok := delta["content"].(string); ok {
				key := fmt.Sprintf("oai_chat:%d", idx)
				meta[key] = outputMeta{routeLabel: routeLabel, indexA: idx}
				delta["content"] = rehydrateChunkedText(key, content, scope, buffers)
				changed = true
			}
		}

	case telemetry.RouteOpenAIResponses:
		evType, _ := obj["type"].(string)
		if evType == "" {
			evType = eventName
		}
		switch evType {
		case "response.output_text.delta":
			if d, ok := obj["delta"].(string); ok {
				outIdx := jsonInt(obj["output_index"], 0)
				cntIdx := jsonInt(obj["content_index"], 0)
				key := fmt.Sprintf("oai_resp:%d:%d", outIdx, cntIdx)
				meta[key] = outputMeta{routeLabel: routeLabel, indexA: outIdx, indexB: cntIdx}
				obj["delta"] = rehydrateChunkedText(key, d, scope, buffers)
				changed = true
			}
		case "response.output_text.done":
			if txt, ok := obj["text"].(string); ok {
				obj["text"] = scope.Rehydrate(txt)
				changed = true
			}
		case "response.completed", "response.done":
			if respObj, ok := obj["response"].(map[string]any); ok {
				if rehydrateOpenAIResponsesObj(respObj, scope) {
					changed = true
				}
			}
		}

	case telemetry.RouteAnthropicMessages:
		evType, _ := obj["type"].(string)
		if evType == "" {
			evType = eventName
		}
		if evType == "content_block_delta" {
			delta, ok := obj["delta"].(map[string]any)
			if ok {
				if dType, _ := delta["type"].(string); dType == "text_delta" {
					if txt, ok := delta["text"].(string); ok {
						idx := jsonInt(obj["index"], 0)
						key := fmt.Sprintf("anth:%d", idx)
						meta[key] = outputMeta{routeLabel: routeLabel, indexA: idx}
						delta["text"] = rehydrateChunkedText(key, txt, scope, buffers)
						changed = true
					}
				}
			}
		}

	case telemetry.RouteGeminiModels:
		cands, _ := obj["candidates"].([]any)
		for i, c := range cands {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			idx := jsonInt(cm["index"], i)
			content, ok := cm["content"].(map[string]any)
			if !ok {
				continue
			}
			parts, _ := content["parts"].([]any)
			for j, pt := range parts {
				pm, ok := pt.(map[string]any)
				if !ok {
					continue
				}
				if txt, ok := pm["text"].(string); ok {
					key := fmt.Sprintf("gem:%d:%d", idx, j)
					meta[key] = outputMeta{routeLabel: routeLabel, indexA: idx, indexB: j}
					pm["text"] = rehydrateChunkedText(key, txt, scope, buffers)
					changed = true
				}
			}
		}
	}

	if !changed {
		return rawData
	}
	b, err := marshalNoEscape(obj)
	if err != nil {
		return rawData
	}
	return string(b)
}

// RehydrateResponseJSON rehydrates assistant text fields ONLY in non-streaming
// JSON responses (never tool-call arguments).
func RehydrateResponseJSON(raw []byte, routeLabel string, scope *vault.Scope) []byte {
	if scope == nil || !scope.VaultEnabled() || len(raw) == 0 {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return raw
	}

	changed := false
	switch routeLabel {
	case telemetry.RouteOpenAIChat:
		choices, _ := obj["choices"].([]any)
		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			msg, ok := cm["message"].(map[string]any)
			if !ok {
				continue
			}
			if content, ok := msg["content"].(string); ok {
				msg["content"] = scope.Rehydrate(content)
				changed = true
			}
		}

	case telemetry.RouteOpenAIResponses:
		changed = rehydrateOpenAIResponsesObj(obj, scope)

	case telemetry.RouteAnthropicMessages:
		blocks, _ := obj["content"].([]any)
		for _, bl := range blocks {
			bm, ok := bl.(map[string]any)
			if !ok {
				continue
			}
			if typ, _ := bm["type"].(string); typ == "text" {
				if txt, ok := bm["text"].(string); ok {
					bm["text"] = scope.Rehydrate(txt)
					changed = true
				}
			}
		}

	case telemetry.RouteGeminiModels:
		cands, _ := obj["candidates"].([]any)
		for _, c := range cands {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			content, ok := cm["content"].(map[string]any)
			if !ok {
				continue
			}
			parts, _ := content["parts"].([]any)
			for _, pt := range parts {
				pm, ok := pt.(map[string]any)
				if !ok {
					continue
				}
				if txt, ok := pm["text"].(string); ok {
					pm["text"] = scope.Rehydrate(txt)
					changed = true
				}
			}
		}
	}

	if !changed {
		return raw
	}
	b, err := marshalNoEscape(obj)
	if err != nil {
		return raw
	}
	return b
}

func rehydrateOpenAIResponsesObj(obj map[string]any, scope *vault.Scope) bool {
	changed := false
	outputs, _ := obj["output"].([]any)
	for _, o := range outputs {
		om, ok := o.(map[string]any)
		if !ok {
			continue
		}
		if typ, _ := om["type"].(string); typ != "message" {
			continue
		}
		parts, _ := om["content"].([]any)
		for _, pt := range parts {
			pm, ok := pt.(map[string]any)
			if !ok {
				continue
			}
			ptType, _ := pm["type"].(string)
			if ptType != "output_text" && ptType != "text" {
				continue
			}
			if txt, ok := pm["text"].(string); ok {
				pm["text"] = scope.Rehydrate(txt)
				changed = true
			}
		}
	}
	return changed
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func jsonInt(v any, fallback int) int {
	switch n := v.(type) {
	case json.Number:
		if i, err := strconv.Atoi(n.String()); err == nil {
			return i
		}
	case float64:
		return int(n)
	case int:
		return n
	}
	return fallback
}
