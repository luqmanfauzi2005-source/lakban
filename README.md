# `lakban`

Local LLM secret-leak prevention reverse proxy and CLI written in Go (`1.27`). Runs 100% on `localhost` with zero external dependencies or root CA setup.

## Product Scope

- **In scope:** Local scanning of outgoing **JSON request bodies** routed through the proxy (`redact`, `block`, `audit`), plus local file scanning via `lakban scan`.
- **Out of scope:** Non-auth headers, query strings, and response bodies are not scanned. Auth headers are forwarded to the upstream provider as-is and stripped from all logs and telemetry.

## Architecture

```text
Client (AI Agent / SDK)
  -> Host-Header Guard (loopback only, DNS-rebinding protection)
  -> Router (/_lakban dashboard/SSE vs provider prefix; rejects unknown endpoints by default)
  -> Fail-Closed Gatekeeper (MaxBodyBytes, Content-Encoding, valid JSON; 0 upstream calls on failure)
  -> JSON Tree Walker (UseNumber) + Multi-Layer Detector (.env, PEM, API keys, JWT, DB/webhook URLs, Luhn, entropy)
  -> Ephemeral Vault (HMAC placeholders; opt-in scoped rehydration)
  -> Upstream ReverseProxy (strips Accept-Encoding, recomputes Content-Length, sanitized ErrorHandler)
```

## Quick Start

```bash
go build ./cmd/lakban
./lakban init
./lakban start
```

Point your AI agent or SDK base URL to `lakban`:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/openai/v1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080/anthropic
export GEMINI_API_BASE=http://127.0.0.1:8080/gemini
```

Open the read-only live telemetry dashboard at `http://127.0.0.1:8080/_lakban/`.

## CLI Commands

- `lakban start [--config lakban.yaml] [--mode redact|block|audit] [--rehydrate] [--allow-remote] [--allow-unknown-json]`
- `lakban scan <path> [--config lakban.yaml] [--max-bytes 2097152]` — CI-ready local scanner (exits `1` on findings, zero-secret masked output, skips binary/oversized files, respects `.gitignore` and `.lakbanignore`).
- `lakban init [dir]` — creates starter `lakban.yaml` and `.lakbanignore` without overwriting existing files.

## Opt-In Rehydration & Tool-Call Limitation

Rehydration is **disabled by default** (`rehydrate: false`). When enabled (`--rehydrate`), placeholders (`<<LAKBAN_<hmac8>_<idx>>>`) are scoped strictly to the originating request and rehydrated **only in assistant text fields** (both non-streaming JSON and streaming SSE).

> **Important:** Rehydration is **never** applied to tool-call / function-call arguments (`tool_calls[].function.arguments`, OpenAI Responses `function_call` arguments, Anthropic `input_json_delta`, or Gemini `functionCall.args`) or unrelated literal tokens.
