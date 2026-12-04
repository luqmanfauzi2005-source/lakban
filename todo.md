# `lakban` — Project TODO & Checklist (v3)

Checklist implementasi berdasarkan **Implementation Plan (v3)** untuk proyek `lakban` (Local LLM Secret-Leak Prevention Proxy & CLI, Go `1.27`).

> **Cakupan Produk:** Pemindaian lokal pada **request body JSON** untuk request melalui proxy (`redact`, `block`, `audit`). Tidak memindai header non-auth (header auth diteruskan ke upstream & dihilangkan dari telemetry), query string, dan response body.

---

## 1. Project Foundation & Config Hardening (`go.mod`, `internal/config`)

- [x] Inisialisasi repositori Git, `LICENSE`, dan `.gitignore`
- [x] Samakan `go.mod` ke `go 1.27` dan jalankan `go mod tidy` untuk menghasilkan `go.sum`
- [x] `internal/config/config.go`:
  - [x] `yaml.NewDecoder` dengan `KnownFields(true)` (tolak typo field YAML)
  - [x] Field `AllowUnknownJSON` (default `false`), `AllowRemote` (default `false`), dan `Config.Snapshot()` (deep copy) untuk snapshot `Mode` per request — pemakaian per request menunggu `internal/proxy`
  - [x] **C6:** Validasi `host` loopback (tolak non-loopback seperti `0.0.0.0` kecuali `--allow-remote`)
  - [x] **C8:** `Load(path, explicit)` — gagal jika `--config <path>` eksplisit tidak ditemukan; tolak file YAML multi-dokumen
  - [x] Validasi `EntropyThreshold > 0`, URL upstream (tanpa kredensial/query/fragment), nama provider unik, prefix kanonik \& tabrakan dengan `/_lakban` (case-insensitive), kompilasi `CustomRules` (severity valid, id unik, tidak match string kosong) dan `allowlist` saat load
- [x] `internal/config/env.go`:
  - [x] Perbesar `scanner.Buffer` (hingga `1 MiB`) untuk baris `.env` panjang (mis. PEM)
  - [x] Tangani inline comment (termasuk setelah nilai berkutip), escape sequence kutip ganda (`"\n"`), nilai berkutip multi-baris, BOM UTF-8, `export<TAB>`, dan lewati URL non-kredensial tanpa query / angka float
- [x] `internal/config/ignore.go`:
  - [x] **H6:** Prefix `re:` untuk regex vs literal di `.lakbanignore` + peringatan jika regex mencocokkan string kosong; `CompileIgnorePatterns` \& penanganan BOM
- [x] Unit test untuk `internal/config` (`config_test.go`, `env_test.go`, `ignore_test.go`) mencakup C6, C8, dan H6

---

## 2. Detection Engine Hardening (`internal/detector`)

- [x] `internal/detector/luhn.go`:
  - [x] Ganti `unicode.IsDigit` dengan pengecekan ASCII digit murni (`r < '0' || r > '9'`)
- [x] `internal/detector/entropy.go`:
  - [x] Perbaiki `hexHashRe` agar mendukung huruf besar & kecil (`[0-9a-fA-F]{40}|[0-9a-fA-F]{64}`)
  - [x] **H1:** Lewati `data:...;base64,...` URI (dan field biner `inline_data.data`, `inlineData.data`, `source.data` via `IsBinaryField`) pada entropy scanner
  - [x] **H2:** Pecah token pada `/` agar path file coding agent (`/usr/lib/python3.12/...`) tidak false positive
  - [x] **H3:** Terapkan threshold entropy sesuai charset (`hex >= 3.0`, `base64/mixed >= 4.2`)
- [ ] `internal/detector/rules.go` & `internal/detector/detector.go`:
  - [ ] Rules: full-block PEM + deteksi blok PEM terpotong (ditolak pada mode `redact`/`block`), API keys, JWT, DB URLs, webhook URLs (Slack/Discord tanpa query), Email & Luhn Credit Card, serta `.env` exact match
  - [ ] **H4:** Severity-to-action mapping (`low` seperti `pii-email` & `high-entropy` default hanya `audit`; `high`/`critical` memicu `redact`/`block`)
  - [ ] **H5:** Deterministic overlap resolution (severity tertinggi -> terpanjang -> paling awal) & back-to-front replacement
- [ ] `internal/detector/detector_test.go`:
  - [ ] Unit test lengkap untuk semua rule, H1–H5, dan `FuzzLuhn`

---

## 3. Ephemeral Vault & Zero-Secret Telemetry (`internal/vault`, `internal/telemetry`)

- [ ] `internal/vault/vault.go` & `vault_test.go`:
  - [ ] Ephemeral in-memory vault (opt-in `rehydrate: false` default) dengan pencarian token terbatas ke request asal
  - [ ] Token placeholder deterministik per-proses berbasis HMAC (`<<LAKBAN_<hmac8>_<idx>>>`) atau nonce per-request
- [ ] `internal/telemetry/hub.go` & `hub_test.go`:
  - [ ] Ring buffer & SSE broadcaster metadata-only (`Timestamp`, `RequestID`, `Provider`, `RouteLabel`, `Action`, `FindingsMeta`)
  - [ ] Jaminan zero-secret: tidak pernah menyimpan/mengirim raw secret, fragmen secret, auth header, `URL.Path` mentah, atau query string (hanya label rute terdefinisi)

---

## 4. Fail-Closed Reverse Proxy & Incremental Endpoint Rollout (`internal/proxy`)

### Tahap 1 — Non-Streaming Core & Security Controls
- [ ] **C7:** Middleware validasi header `Host` ∈ {`127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>`} pada semua route termasuk `/_lakban/api/events`
- [ ] **C1:** Router & penolakan default unknown endpoints (`HTTP 403` + pesan JSON jelas) pada mode `redact`/`block`; hormati `allow_unknown_json_endpoints`
- [ ] Fail-closed gatekeeper: validasi batas ukuran (`MaxBodyBytes`), encoding tak didukung, dan JSON rusak — kegagalan inspeksi menghasilkan **0 panggilan upstream** di semua mode termasuk `audit` (untuk request valid pada endpoint didukung, `audit` tetap meneruskan byte asli); blok PEM terpotong ditolak pada mode `redact`/`block`
- [ ] **C3:** JSON tree walker (`json.NewDecoder` + `UseNumber()`) untuk redaksi aman tanpa mematahkan escape JSON (`\"`, `\n`, `\uXXXX`)
- [ ] **C2:** Hapus header `Accept-Encoding` pada request upstream & hitung ulang `Content-Length`
- [ ] **C4:** Telemetry & log hanya mencatat **label rute terdefinisi** (tanpa `URL.Path` mentah maupun `URL.RawQuery`); custom `ErrorHandler` & `ErrorLog` pada `httputil.ReverseProxy`
- [ ] HTTP Server timeouts: `ReadHeaderTimeout: 10s`, tanpa `WriteTimeout` untuk streaming, gunakan `http.NewResponseController(w).Flush()`
- [ ] Dukungan endpoint `/openai/v1/chat/completions` (non-streaming)
- [ ] Mock upstream integration tests (memverifikasi body aktual yang diterima mock upstream termasuk PEM utuh/terpotong) + `FuzzRedactJSON`

### Tahap 2 — Streaming SSE & Multi-Provider
- [ ] `internal/proxy/sse.go`: Parser SSE sesuai WHATWG + buffer terpisah per output + opt-in scoped rehydration (pencarian token dibatasi ke request asal, **hanya** pada field teks asisten, bukan argumen *tool call* atau token literal)
- [ ] Dukungan endpoint `/openai/v1/responses`
- [ ] Dukungan endpoint `/anthropic/v1/messages`
- [ ] **C5:** Dukungan endpoint `/gemini/v1beta/models/*` dengan pemaksaan parameter `alt=sse` (atau tolak rehidrasi pada chunked JSON array)
- [ ] Integration tests streaming (mencakup request paralel, token literal, dan argumen *tool call*) & `FuzzSSEParser`

---

## 5. Read-Only Dashboard, CLI & Documentation (`internal/dashboard`, `internal/cli`, `cmd/lakban`)

- [ ] `internal/dashboard`:
  - [ ] Read-only web UI di `/_lakban/` via `//go:embed static/*`
  - [ ] Dilindungi `Host` header middleware (C7)
  - [ ] Live SSE metadata feed & snippet quick-setup
- [ ] `internal/cli` & `cmd/lakban/main.go`:
  - [ ] `lakban start`: menjalankan proxy & dashboard lokal (mendukung `--config`, `--rehydrate`, `--allow-remote`, dll.)
  - [ ] `lakban scan <path>`: exit code non-zero jika ada temuan (CI-ready), output ter-mask (zero-secret), skip file biner/terlalu besar, hormati `.gitignore` & `.lakbanignore`
  - [ ] `lakban init`: buat `lakban.yaml` / `lakban.example.yaml` dan `.lakbanignore` tanpa menimpa file yang sudah ada
- [ ] Dokumentasi & Contoh Konfigurasi:
  - [ ] `lakban.example.yaml`
  - [ ] `README.md` (cakupan produk, arsitektur, cara pakai AI agent, dan batasan rehidrasi pada argumen *tool call*)

---

## 6. Verification Plan & Release Gate

- [ ] Jalankan seluruh unit & integration tests lokal: `go test -v ./...`
- [ ] Jalankan race detector di CI Linux: `go test -v -race ./...`
- [ ] Jalankan fuzz tests:
  - [x] `go test -fuzz=FuzzLuhn -fuzztime=15s ./internal/detector`
  - [ ] `go test -fuzz=FuzzRedactJSON -fuzztime=15s ./internal/proxy`
  - [ ] `go test -fuzz=FuzzSSEParser -fuzztime=15s ./internal/proxy`
- [ ] Verifikasi kontrol keamanan **C1–C8**:
  - [ ] C1: Endpoint tak dikenal ditolak `403` (0 panggilan ke upstream)
  - [ ] C2: `Accept-Encoding` di-strip sebelum ke upstream
  - [ ] C3: JSON tree redaction aman pada `\uXXXX`, kutip ganda, dan newline
  - [ ] C4: `URL.Path` mentah & `?key=AIza...` tidak bocor di log, `ErrorHandler`, maupun telemetry (hanya label rute terdefinisi)
  - [ ] C5: Streaming Gemini memaksa `alt=sse`
  - [ ] C6: Host non-loopback ditolak tanpa `--allow-remote`
  - [ ] C7: Header `Host` DNS rebinding ditolak di proxy & `/_lakban/`
  - [ ] C8: `--config` hilang mengembalikan error
- [ ] Verifikasi kontrol false-positive **H1–H6**:
  - [ ] H1 & H2: Data URI / base64 image & path `/usr/lib/...` tidak false positive
  - [ ] H3: Hex 32-char secret tertangkap dengan threshold sesuai charset (`>= 3.0`), hash hex 40/64-char dilewati entropy scanner (secret 64-char ditangani via `.env` exact match atau rule)
  - [ ] H4: Email tidak memblokir request pada default severity mapping
  - [ ] H5: PEM multiline teredaksi penuh & PEM terpotong ditolak (`redact`/`block`) terverifikasi pada body mock upstream tanpa merusak span lain
  - [ ] H6: `.lakbanignore` `re:` vs literal & peringatan empty-match
- [ ] Verifikasi **Zero-Secret Telemetry**: secret sintetis, fragmen, auth header, `URL.Path` mentah, dan query string absen dari output CLI, log, ring buffer, SSE, dan respons error
