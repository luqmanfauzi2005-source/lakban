# lakban

[![CI](https://github.com/luqmanfauzi2005-source/lakban/actions/workflows/ci.yml/badge.svg)](https://github.com/luqmanfauzi2005-source/lakban/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Localhost reverse proxy and CLI that strips secrets out of outgoing LLM requests before they leave your machine. No root CA certificates, no cloud middleman, single Go binary.

You paste a config file or `.env` into an AI coding agent; `lakban` sits between your agent and OpenAI, Anthropic, or Gemini and rewrites the JSON payload on the way out:

```json
// Sent by your AI agent
{"model": "gpt-4o", "messages": [{"role": "user", "content": "check key sk-proj-abcdefghijklmnopqrstuvwxyz123456"}]}

// Forwarded to upstream
{"model": "gpt-4o", "messages": [{"role": "user", "content": "check key [REDACTED:openai-api-key]"}]}
```

## Quick Start

```bash
git clone https://github.com/luqmanfauzi2005-source/lakban.git
cd lakban
go build -o lakban ./cmd/lakban
./lakban init    # optional: creates lakban.yaml and .lakbanignore
./lakban start   # listens on http://127.0.0.1:8080 (mode: redact)
```

Point your SDK or coding agent at the proxy:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/openai/v1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080/anthropic
export GEMINI_API_BASE=http://127.0.0.1:8080/gemini
```

Open `http://127.0.0.1:8080/_lakban/` for the live, read-only dashboard (metadata only—no raw secrets, auth headers, or URL paths are stored or streamed).

## How It Works

`lakban` inspects outgoing JSON request bodies (headers like `Authorization` and `x-api-key` pass straight through to the provider and are stripped from logs/telemetry).

1. **Loopback & endpoint checks** — rejects non-loopback `Host` headers (DNS-rebinding protection) and unknown endpoints by default (`403`).
2. **Fail-closed gatekeeper** — rejects oversized payloads, unsupported `Content-Encoding`, malformed JSON, or truncated PEM blocks before any upstream connection is opened.
3. **Multi-layer detection** — matches `.env` values, PEM keys, provider tokens (OpenAI, Anthropic, AWS, GitHub, Google, Slack, Stripe, HuggingFace, NPM), JWTs, database/webhook URLs, Luhn card numbers, and high-entropy strings (skipping base64 image data URIs and file paths).
4. **Modes** — `redact` (default: replaces high/critical secrets), `block` (returns `400` without calling upstream), or `audit` (logs metadata only, forwards original bytes).

## Opt-In Rehydration (`--rehydrate`)

By default, redacted secrets stay `[REDACTED:<rule>]`. With `--rehydrate` (or `rehydrate: true`), `lakban` swaps secrets for request-scoped HMAC placeholders (`<<LAKBAN_<hmac8>_<idx>>>`) and restores them in the assistant's text response (JSON and SSE streams).

Tool-call / function-call arguments (`tool_calls[].function.arguments`, `input_json_delta`, `functionCall.args`) are never rehydrated, so a prompt-injected model cannot trick the proxy into passing your secret into a tool execution.

## CLI Reference

| Command | What it does |
| :--- | :--- |
| `lakban start` | Start proxy & `/_lakban/` dashboard. Flags: `--config`, `--mode redact\|block\|audit`, `--port`, `--host`, `--rehydrate`, `--allow-remote`, `--allow-unknown-json`. |
| `lakban scan <path>` | Scan local files/dirs in CI (`--max-bytes`). Exits `1` on findings, masks matched values, skips binaries, respects `.gitignore` and `.lakbanignore` (`re:` for regex). |
| `lakban init [dir]` | Write starter `lakban.yaml` and `.lakbanignore` without overwriting existing files. |

See [lakban.example.yaml](lakban.example.yaml) for custom rules, allowlists, and provider overrides.

## License

[MIT](LICENSE)
