# lakban

[![CI](https://github.com/luqmanfauzi2005-source/lakban/actions/workflows/main.yml/badge.svg)](https://github.com/luqmanfauzi2005-source/lakban/actions/workflows/main.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Localhost reverse proxy and CLI that strips secrets out of LLM requests before they leave your machine — no root CA install, single Go binary.

```json
// Sent by your AI agent
{"model": "gpt-4o", "messages": [{"role": "user", "content": "check key sk-proj-abcdefghijklmnopqrstuvwxyz123456"}]}

// Forwarded to OpenAI / Anthropic / Gemini
{"model": "gpt-4o", "messages": [{"role": "user", "content": "check key [REDACTED:openai-api-key]"}]}
```

```text
$ lakban scan .
config.txt:1: rule=github-token category=api-key severity=critical [REDACTED]
found 1 potential secret(s)
```

## Quick Start

```bash
git clone https://github.com/luqmanfauzi2005-source/lakban.git
cd lakban
go build -o lakban ./cmd/lakban
./lakban init    # optional: creates lakban.yaml and .lakbanignore
./lakban start   # listens on http://127.0.0.1:8080 (mode: redact)
```

Point your AI coding agent or SDK at `lakban`:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/openai/v1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080/anthropic
export GEMINI_API_BASE=http://127.0.0.1:8080/gemini
```

Open `http://127.0.0.1:8080/_lakban/` for the read-only live telemetry feed (metadata only — no raw secrets, auth headers, or URL paths are stored or streamed).

## Detection & Modes

| Layer | What it handles |
| :--- | :--- |
| `.env` exact match | Values loaded from `.env` / `.env.local` (including multi-line PEMs), skipping booleans, numbers, and credential-free URLs |
| Built-in rules | Full & truncated PEM keys, OpenAI/Anthropic/AWS/GitHub/Google/Slack/Stripe/HuggingFace/NPM tokens, JWTs, DB & webhook URLs, Luhn cards, emails |
| Entropy scanner | Charset-aware thresholds (`hex >= 3.0`, `base64/mixed >= 4.2`), skipping `data:...;base64,...` URIs, binary fields, and file paths |
| Modes | `redact` (default: replaces high/critical findings), `block` (`400` before upstream), `audit` (logs metadata, forwards original bytes) |

Request guards run in all modes before any upstream connection is opened: loopback-only `Host` header check, `403` on unknown endpoints by default, `MaxBodyBytes` limit, `Content-Encoding` check, valid JSON check, and `400` on truncated PEM keys in `redact`/`block`.

## Opt-In Rehydration (`--rehydrate`)

Disabled by default. With `--rehydrate` (or `rehydrate: true`), `lakban` replaces secrets with request-scoped HMAC placeholders (`<<LAKBAN_<hmac8>_<idx>>>`) and restores them in the assistant's text response (non-streaming JSON and SSE streams).

Tool-call arguments (`tool_calls[].function.arguments`, `input_json_delta`, `functionCall.args`) are never rehydrated, preventing prompt-injected tool calls from passing secrets into tool execution.

## CLI

| Command | Purpose |
| :--- | :--- |
| `lakban start` | Run the proxy and `/_lakban/` dashboard. Flags: `--config`, `--mode`, `--port`, `--host`, `--rehydrate`, `--allow-remote`, `--allow-unknown-json`. |
| `lakban scan <path>` | CI-ready local scanner (`--max-bytes`). Exits `1` on findings, masks matched text, skips binaries, honors `.gitignore` and `.lakbanignore` (`re:` for regex). |
| `lakban init [dir]` | Write starter `lakban.yaml` and `.lakbanignore` without overwriting existing files. |

See [lakban.example.yaml](lakban.example.yaml) for custom rules, allowlists, and provider configuration.

## Status

Pre-1.0. Scans outgoing JSON request bodies on supported provider routes (`/openai/v1/chat/completions`, `/openai/v1/responses`, `/anthropic/v1/messages`, `/gemini/v1beta/models/*`); auth headers pass through untouched and response bodies are not scanned.

## License

[MIT](LICENSE)
