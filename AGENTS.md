# `lakban` — AGENTS.md

Local LLM secret-leak prevention reverse proxy & CLI written in Go (`github.com/lakban-dev/lakban`, Go `1.27`).

> Structure and conventions in this file follow real-world Go `AGENTS.md` patterns from [`agentsmd/agents.md`](https://github.com/agentsmd/agents.md), [`cli/cli`](https://github.com/cli/cli/blob/trunk/AGENTS.md), [`traefik/traefik`](https://github.com/traefik/traefik/blob/master/AGENTS.md), [`caddyserver/caddy`](https://github.com/caddyserver/caddy/blob/master/AGENTS.md), and [`Infisical/infisical`](https://github.com/Infisical/infisical/blob/main/cli/AGENTS.md).

## Product Scope

- **In scope:** Local scanning of outgoing **JSON request bodies** routed through the proxy (`redact`, `block`, `audit`) and local file scanning via `lakban scan`.
- **Out of scope:** Scanning non-auth headers, query strings, or response bodies. Auth headers are forwarded to upstream as-is and stripped from all telemetry/logs.

## Read Before Changing

| When working on | Read first |
| --- | --- |
| Any feature, milestone, or release gate | [`todo.md`](todo.md) (authoritative v3 checklist, C1–C8, H1–H6) |
| Config parsing, defaults, host/URL validation | [`internal/config/config.go`](internal/config/config.go) |
| `.env` secret extraction or `.lakbanignore` | [`internal/config/env.go`](internal/config/env.go), [`internal/config/ignore.go`](internal/config/ignore.go) |
| Entropy, Luhn, or detection rules | [`internal/detector/entropy.go`](internal/detector/entropy.go), [`internal/detector/luhn.go`](internal/detector/luhn.go) |

## Repository Layout

```text
cmd/lakban/          # CLI entrypoint (planned)
internal/
  config/            # YAML config (KnownFields), loopback guard, .env & .lakbanignore loaders
  detector/          # Luhn, charset-aware Shannon entropy, regex rules, overlap resolution
  vault/             # Ephemeral in-memory HMAC placeholder vault, opt-in rehydration (planned)
  telemetry/         # Zero-secret metadata ring buffer & SSE hub (planned)
  proxy/             # Host guard, fail-closed gatekeeper, JSON tree redactor, SSE parser (planned)
  dashboard/         # Read-only /_lakban/ UI via //go:embed static/* (planned)
  cli/               # start, scan, init subcommands (planned)
```

## Request Lifecycle & Middleware Order

Runtime proxy requests must follow this exact order:

```text
Client
  -> Host-Header Guard (C7: loopback Host check on ALL routes including /_lakban/)
  -> Router (/_lakban dashboard/SSE vs configured Provider Prefix; reject unknown endpoints C1)
  -> Fail-Closed Gatekeeper (MaxBodyBytes, supported encoding, valid JSON; 0 upstream calls on failure in ALL modes including audit)
  -> JSON Tree Walker (C3: json.NewDecoder + UseNumber) + Detector (H1–H5; reject truncated PEM in redact/block) + Ephemeral Vault
  -> Upstream ReverseProxy (strip Accept-Encoding C2, recalculate Content-Length, sanitize ErrorHandler C4; audit forwards original bytes on valid requests)
  -> SSE Parser (WHATWG, per-output buffers) & Scoped Rehydration (opt-in; per-request token scope, assistant text only, never tool-call args)
```

- **Host-header validation runs first** on every route, including `/_lakban/` and `/_lakban/api/events`.
- **`/_lakban` is reserved**; provider prefixes colliding with `/_lakban` must fail validation at load time.
- **Snapshot `Mode` per request** so runtime behavior is deterministic throughout a request's lifecycle.

## Invariants (Do Not Break)

### Zero-Secret Telemetry & Logging
- Never store, log, broadcast over SSE, or return in error responses: raw secrets, secret fragments, `Authorization`/auth headers, raw `URL.Path`, or `URL.RawQuery` (e.g. `?key=AIza...`).
- Telemetry, CLI output, error responses, and proxy error logs record only **predefined route labels** (e.g. `openai_chat`, `openai_responses`, `anthropic_messages`, `gemini_models`, `unknown_route`)—never raw request paths or query strings. Custom `ErrorHandler` and `ErrorLog` are mandatory on `httputil.ReverseProxy`.

### Security Controls (C1–C8)
- **C1:** Unknown endpoints return `HTTP 403` with a clear JSON error (0 upstream calls) in `redact`/`block` modes unless `allow_unknown_json_endpoints: true`.
- **C2:** Strip `Accept-Encoding` before forwarding to upstream and recompute `Content-Length` after body mutation.
- **C3:** Mutate JSON via a JSON tree walker (`json.NewDecoder` + `UseNumber()`) so escapes (`\"`, `\n`, `\uXXXX`) are never corrupted.
- **C4:** Strip raw paths and query strings from all logs, telemetry, and `ReverseProxy` error paths; emit predefined route labels only.
- **C5:** Gemini streaming (`/gemini/v1beta/models/*`) enforces `alt=sse` (or rejects rehydration on chunked JSON arrays).
- **C6:** Reject non-loopback `host` bindings (e.g. `0.0.0.0`) unless `allow_remote` / `--allow-remote` is set.
- **C7:** Reject DNS-rebinding `Host` headers outside `{127.0.0.1:<port>, localhost:<port>, [::1]:<port>}` across proxy and dashboard routes.
- **C8:** `config.Load(path, true)` must fail if an explicitly passed `--config` file does not exist; YAML decoding uses `KnownFields(true)`.
- **Fail-Closed Inspection (All Modes):** Inspection failures (`MaxBodyBytes` exceeded, unsupported encoding, malformed JSON) must fail closed with **0 upstream calls** in all modes, including `audit`. For valid requests on supported endpoints, `audit` forwards the original unmodified bytes.
- **Truncated PEM Protection:** In `redact` and `block` modes, truncated PEM private key blocks must be rejected (0 upstream calls) so key material cannot leak past header-only redaction.

### False-Positive Controls (H1–H6)
- **H1:** Entropy scanner skips `data:...;base64,...` URIs and binary fields (`inline_data.data`, `source.data`).
- **H2:** Split tokens on `/` so filesystem paths (`/usr/lib/python3.12/...`) do not trigger entropy hits.
- **H3:** Charset-aware entropy thresholds (`hex >= 3.0`, `base64/mixed >= 4.2`), uppercase+lowercase hex hash filtering (`[0-9a-fA-F]{40}|[0-9a-fA-F]{64}`), pure ASCII digit check in Luhn.
- **H4:** Severity-to-action mapping: `low` findings (`pii-email`, `high-entropy`) default to `audit`; `high`/`critical` trigger `redact`/`block`.
- **H5:** Deterministic overlap resolution (highest severity -> longest span -> earliest offset) with back-to-front replacement.
- **H6:** `.lakbanignore` treats `re:` entries as regex (warning on empty-string match) and all other entries as exact literals.

### Rehydration, HTTP Server & CLI Contracts
- **Rehydration:** Disabled by default (`rehydrate: false`). When enabled:
  - Token lookup is strictly scoped to the originating request (never shared across concurrent requests).
  - Streaming rehydration isolates buffers per output/choice.
  - Rehydrate **only** assistant text fields—never tool-call arguments and never unrelated literal tokens.
- **HTTP timeouts:** Set `ReadHeaderTimeout: 10s`; omit `WriteTimeout` to support SSE streaming; flush via `http.NewResponseController(w).Flush()`.
- **CLI:**
  - `lakban scan <path>`: non-zero exit code on findings, masked output (zero-secret), skip binary/oversized files, respect `.gitignore` and `.lakbanignore`.
  - `lakban init`: never overwrite existing `lakban.yaml` or `.lakbanignore`.
- **Dependencies:** Prefer the Go standard library. Do not add third-party modules unless strictly necessary (currently only `gopkg.in/yaml.v3`).

## Local Development & Validation

Run all commands from the repository root using the Go toolchain declared in `go.mod` (`go 1.27`).

### Fast Iteration (Targeted Package)
```bash
go test -v ./internal/<package>/...
```

### Build & Full Test Suite
```bash
go build ./...
go test -v ./...
```

### Race Detection (CI / Linux)
```bash
go test -v -race -count=1 ./...
```

### Fuzz Targets (Required for Untrusted Parsers & Redactors)
```bash
go test -fuzz=FuzzLuhn -fuzztime=15s ./internal/detector
go test -fuzz=FuzzRedactJSON -fuzztime=15s ./internal/proxy
go test -fuzz=FuzzSSEParser -fuzztime=15s ./internal/proxy
```

## Testing Conventions

- **Table-driven tests** are the preferred pattern for unit tests (`config`, `detector`, `vault`, `telemetry`).
- **Test isolation:** Use `httptest.NewServer` and ephemeral loopback ports (`127.0.0.1:0`)—never bind fixed ports or call real external LLM APIs in unit/integration tests.
- **Upstream body & zero-secret assertions:** Proxy tests must inspect the actual body received by the mock upstream (including PEM full-block and truncated-PEM rejection), and zero-secret tests must cover CLI output, telemetry event history, SSE events, and HTTP error responses.
- **Rehydration concurrency & boundary tests:** Must cover parallel/concurrent requests, literal placeholder-like tokens, chunk-split placeholders across per-output buffers, and tool-call arguments.
- **Synthetic secrets only:** Never commit real API keys, tokens, or credentials in tests, fixtures, or docs.
- **Keep `todo.md` in sync:** Check off completed items in `todo.md` only after their tests pass.
