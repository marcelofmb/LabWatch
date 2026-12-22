# LabWatch Security Audit Report

**Audit Scope:** Full-stack codebase review of the **LabWatch** Home Lab & Linux Security Monitoring Dashboard (`src/app/api/*`, `src/lib/*`, `src/components/*`, `next.config.ts`, `Dockerfile`, `docker-compose.yml`, `.env.example`, and `agent/*`).  
**Date:** 2026-12-21  

---

## Executive Summary

The initial LabWatch implementation relied heavily on trusted-LAN assumptions: `POST /api/ingest` failed open when `LABWATCH_API_KEY` was blank, all 18 remaining read and administrative API routes lacked authentication entirely, webhook URLs lacked SSRF filtering, API endpoints lacked Zod input schemas and payload size/rate limits, HTTP security headers were absent, CSV exports did not neutralize spreadsheet formulas, and container defaults bound port `9090` to `0.0.0.0` while running the collector image as `root`.

All **14 findings** (2 Critical, 6 High, 5 Medium, 1 Low) were documented, remediated across the API, SQLite, frontend, container, and collector layers, and verified with automated regression test suites, TypeScript compilation, ESLint, and a Next.js production build.

---

## Findings

### [FINDING-01] Fail-Open Authentication on `POST /api/ingest`
- **Severity:** Critical
- **Location:**
  - `src/app/api/ingest/route.ts:31-43`
  - `src/lib/seed.ts:569` (`require_api_key = 'false'`)
  - `.env.example:7-9` (`LABWATCH_API_KEY=`)
  - `docker-compose.yml:10` (`LABWATCH_API_KEY: "${LABWATCH_API_KEY:-}"`)
- **Description & Impact:** `POST /api/ingest` only enforces `X-API-Key` validation when `LABWATCH_API_KEY` is non-empty or the database setting `require_api_key` is `'true'`. By default, both are unset/false, allowing any unauthenticated network client to inject arbitrary hosts, SSH events, firewall logs, Docker states, and port alerts, polluting security telemetry and triggering outbound webhooks.
- **Planned Fix:** Implement fail-closed authentication in `src/lib/auth.ts`: reject requests with `401 Unauthorized` whenever `process.env.LABWATCH_API_KEY` is missing or blank, or when `X-API-Key` is missing, empty, or invalid. On `POST /api/ingest`, accept either `LABWATCH_API_KEY` or an active scoped key in `api_keys` (only while `LABWATCH_API_KEY` is configured).
- **Status:** Fixed (Verified)

---

### [FINDING-02] Missing Authentication & Authorization on All Other Mutating and Sensitive Read API Endpoints
- **Severity:** Critical
- **Location:**
  - `src/app/api/overview/route.ts:7`
  - `src/app/api/events/[id]/route.ts:9`
  - `src/app/api/ssh/route.ts:7`
  - `src/app/api/firewall/route.ts:8`
  - `src/app/api/infrastructure/route.ts:8`
  - `src/app/api/ports/baseline/route.ts:34,96`
  - `src/app/api/simulator/route.ts:8,13`
  - `src/app/api/topology/route.ts:27`
  - `src/app/api/rules/route.ts:26,93`
  - `src/app/api/rules/[id]/route.ts:22,121`
  - `src/app/api/rules/evaluate/route.ts:6`
  - `src/app/api/webhooks/route.ts:19,23`
  - `src/app/api/webhooks/[id]/route.ts:19,92`
  - `src/app/api/webhooks/test/route.ts:8`
  - `src/app/api/settings/route.ts:11,105`
  - `src/app/api/settings/retention/run/route.ts:6`
  - `src/app/api/settings/api-keys/route.ts:7,50`
  - `src/app/api/search/route.ts:7`
- **Description & Impact:** None of these 18 routes check `X-API-Key` or an authenticated dashboard session. Any unauthenticated client can read sensitive host/network logs and webhook configurations, generate or revoke ingestion API keys (`POST/DELETE /api/settings/api-keys`), disable `require_api_key` (`PATCH /api/settings`), purge stored logs (`POST /api/settings/retention/run`), alter port baselines, or trigger test webhook requests.
- **Planned Fix:** Enforce fail-closed `requireApiAuth(request)` across all mutating and sensitive read routes (supporting `X-API-Key` or a signed `HttpOnly; SameSite=Strict` dashboard session cookie issued by `POST /api/auth/session` after verifying `LABWATCH_API_KEY`). Add a minimal unauthenticated `GET /api/health` liveness endpoint (`{ status: "ok" }`) for Docker healthchecks.
- **Status:** Fixed (Verified)

---

### [FINDING-03] Non-Constant-Time API Key Length Check & Database Hash Lookup Timing Side-Channel
- **Severity:** High
- **Location:**
  - `src/app/api/ingest/route.ts:8-29,34-39`
- **Description & Impact:** `isValidEnvKey` returns early when `a.length !== b.length` before calling `crypto.timingSafeEqual`, leaking the exact byte length of `LABWATCH_API_KEY` via response timing. Additionally, `isValidStoredApiKey` performs a direct SQL equality lookup (`WHERE key_hash = ?`) rather than verifying hashes in constant time in Node.js.
- **Planned Fix:** Hash both the provided key and configured `LABWATCH_API_KEY` with SHA-256 (always 32 bytes) before calling `crypto.timingSafeEqual`, eliminating length leaks, and verify active `api_keys` hashes in Node.js via `crypto.timingSafeEqual`.
- **Status:** Fixed (Verified)

---

### [FINDING-04] Missing Rate Limiting and Unbounded Request Body Sizes (DoS)
- **Severity:** High
- **Location:**
  - `src/app/api/ingest/route.ts:44-50`
  - `src/app/api/rules/route.ts:105-109`
  - `src/app/api/webhooks/route.ts:31-35`
  - `src/app/api/webhooks/test/route.ts:16-20`
  - `src/app/api/settings/route.ts:111-115`
  - `src/app/api/ports/baseline/route.ts:42-46`
  - `src/app/api/events/[id]/route.ts:20-24`
  - `src/lib/ingest.ts:41-64`
- **Description & Impact:** Route handlers call `await request.json()` without checking `Content-Length` or streaming byte limits, and `ingestPayload` processes arrays of arbitrary length. An attacker (or compromised host) could send multi-megabyte JSON payloads or high-frequency requests to exhaust server memory, event loop, or SQLite disk space.
- **Planned Fix:** Create `src/lib/http-security.ts` with `readJsonWithLimit(request, maxBytes)` (enforcing `1 MiB` max on `/api/ingest`, `128 KiB` on admin/mutation routes, returning `413 Payload Too Large` when exceeded and `400 Bad Request` on malformed JSON) and an in-memory sliding-window rate limiter (`checkRateLimit`) returning `429 Too Many Requests` with `Retry-After` headers.
- **Status:** Fixed (Verified)

---

### [FINDING-05] Server-Side Request Forgery (SSRF), Redirect Following & Header Injection in Webhooks
- **Severity:** High
- **Location:**
  - `src/app/api/webhooks/route.ts:10-17,69`
  - `src/app/api/webhooks/[id]/route.ts:10-17,64-80`
  - `src/app/api/webhooks/test/route.ts:46-54`
  - `src/lib/rules-engine.ts:218-239`
- **Description & Impact:** Webhook URLs only validate `http:`/`https:`, permitting SSRF targets such as `http://127.0.0.1`, `http://169.254.169.254` (cloud metadata), or internal LAN services (`10.0.0.0/8`, `192.168.0.0/16`). Furthermore, `POST /api/webhooks/test` accepts arbitrary unstored `url` payloads, `fetch` follows redirects by default, and `secret_header` splits on `:` without validating header names against CRLF or forbidden header characters.
- **Planned Fix:** Add strict `validateWebhookUrl` + DNS resolution IP checks rejecting loopback, link-local, multicast, unspecified, and RFC1918/ULA private ranges (unless `LABWATCH_ALLOW_PRIVATE_WEBHOOKS=true` is explicitly set by the operator), use `redirect: "error"` on outbound webhook `fetch`, reject CRLF/invalid header names in `secret_header`, and validate `webhookId` / strict URL rules on `/api/webhooks/test`.
- **Status:** Fixed (Verified)

---

### [FINDING-06] Missing Zod Schema Validation Across `POST /api/ingest` and API Endpoints
- **Severity:** High
- **Location:**
  - `src/app/api/ingest/route.ts:44-70`
  - `src/lib/ingest.ts:33-64,138-455`
  - `src/app/api/events/[id]/route.ts:19-31`
  - `src/app/api/ports/baseline/route.ts:34-60,96-135`
  - `src/app/api/rules/route.ts:93-138`
  - `src/app/api/rules/[id]/route.ts:32-98`
  - `src/app/api/webhooks/route.ts:23-56`
  - `src/app/api/webhooks/[id]/route.ts:30-86`
  - `src/app/api/settings/route.ts:105-135`
  - `src/app/api/settings/retention/run/route.ts:6-24`
  - `src/app/api/settings/api-keys/route.ts:7-18,50-61`
  - `src/app/api/simulator/route.ts:13-25`
- **Description & Impact:** No Zod schemas exist anywhere in the API layer. Routes cast `await request.json()` to TypeScript interfaces without runtime verification, permitting unexpected extra properties, unbounded string lengths, invalid IPv4/IPv6 strings, out-of-range ports, arbitrary event types, and silent type coercion bugs (`Number(...)`, `String(...)`).
- **Planned Fix:** Install `zod` and define strict `.strict()` schemas in `src/lib/validation.ts` for `POST /api/ingest` (`ssh`, `ufw`, `docker`, `ports` arrays capped at 500 items each, strict hostname/IP/port/string bounds) and every mutating API endpoint and query parameter set.
- **Status:** Fixed (Verified)

---

### [FINDING-07] Missing HTTP Security Headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`)
- **Severity:** High
- **Location:**
  - `next.config.ts:1-17`
- **Description & Impact:** Responses omit `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`, and emit `X-Powered-By: Next.js`, increasing exposure to clickjacking, MIME-type confusion, and XSS escalation.
- **Planned Fix:** Set `poweredByHeader: false` and configure `async headers()` in `next.config.ts` applying `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Cross-Origin-Opener-Policy: same-origin`, and `X-DNS-Prefetch-Control: off` across `/(.*)`.
- **Status:** Fixed (Verified)

---

### [FINDING-08] Overly Broad Container Network Binding, Missing Required Secret, Root Collector Container & Permissive SQLite File Mode
- **Severity:** High
- **Location:**
  - `docker-compose.yml:6-38`
  - `agent/Dockerfile:1-12`
  - `Dockerfile:40-48`
  - `src/lib/db.ts:189-198`
  - `agent/labwatch-collector.service:17`
- **Description & Impact:**
  1. `docker-compose.yml:7` binds port `9090` to `0.0.0.0` by default instead of `127.0.0.1` (or explicit `LABWATCH_BIND_IP`).
  2. `docker-compose.yml:10` defaults `LABWATCH_API_KEY` to `""`, encouraging unauthenticated operation.
  3. `agent/Dockerfile` lacks a `USER` directive (running as `root`), and `docker-compose.yml` does not set `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, or `read_only: true` on containers.
  4. `Dockerfile:46` probes `/api/overview` for healthchecks (which will return `401` once read endpoints require auth).
  5. `src/lib/db.ts:192` creates `data/labwatch.db` with default umask (`0o644`), leaving sensitive logs and hashed keys world-readable on disk.
- **Planned Fix:** Bind Compose port via `${LABWATCH_BIND_IP:-127.0.0.1}:${LABWATCH_PORT:-9090}:3000`; require `${LABWATCH_API_KEY:?...}` in Compose; enable `read_only: true`, `tmpfs`, `cap_drop: [ALL]`, and `no-new-privileges:true`; run `agent/Dockerfile` under a non-root `labwatch` user (documenting `adm`/`docker` group access for host socket/log reads); point `Dockerfile` `HEALTHCHECK` to `/api/health` and `chmod 700 /app/data`; enforce `0o700` on the DB directory and `0o600` on SQLite files in `src/lib/db.ts`.
- **Status:** Fixed (Verified)

---

### [FINDING-09] Plaintext Webhook Tokens and Secret Headers Exposed in API Responses
- **Severity:** Medium
- **Location:**
  - `src/lib/rules-engine.ts:69-87,287-293`
  - `src/app/api/rules/route.ts:34,79`
  - `src/app/api/webhooks/route.ts:20,74`
  - `src/app/api/webhooks/[id]/route.ts:88-89`
- **Description & Impact:** `listWebhooks()` returns full `webhooks` table columns including full Discord/Slack webhook URLs (which act as bearer tokens) and plaintext `secret_header` values in `GET`, `POST`, and `PATCH` JSON responses.
- **Planned Fix:** Add a `toPublicWebhook()` projection returning `url_masked` (origin + truncated path, never the secret token) and `has_secret_header: boolean` across all webhook and rule list/mutation API responses.
- **Status:** Fixed (Verified)

---

### [FINDING-10] CSV Formula Injection in Log Exports & Unescaped `LIKE` Wildcards in SQL Queries
- **Severity:** Medium
- **Location:**
  - `src/lib/export.ts:19-33`
  - `src/app/api/overview/route.ts:126-132`
  - `src/app/api/ssh/route.ts:124-130`
  - `src/app/api/firewall/route.ts:115-121`
  - `src/app/api/rules/route.ts:47-53`
  - `src/app/api/ports/baseline/route.ts:82`
- **Description & Impact:**
  1. `escapeCsvCell` in `src/lib/export.ts` does not neutralize leading spreadsheet formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`). Untrusted log data (such as an attacker-supplied SSH username `=cmd|...`) exported to CSV could execute commands if opened in Excel or LibreOffice.
  2. `LIKE ?` search parameters interpolate user `search` text directly as `%${search}%` without escaping `%`, `_`, or `\` (`ESCAPE '\'`), allowing wildcard abuse in search queries.
  3. Although all query parameters use `?` bindings, dynamic `WHERE` clause interpolation (`${whereSql}`) should be paired with strict `ESCAPE '\'` helper escaping and static SQL structure checks.
- **Planned Fix:** Prefix spreadsheet formula-leading strings (`^[=+\-@\t\r]`) with `'` in `src/lib/export.ts` (`sanitizeCsvCell`), sanitize control characters/null bytes across ingested log strings, and escape `LIKE` metacharacters (`\`, `%`, `_`) with `ESCAPE '\'` in all search queries.
- **Status:** Fixed (Verified)

---

### [FINDING-11] Regex Backtracking (ReDoS), Unbounded Log Line Reads, Unvalidated IPs/Ports & State Permissions in `agent/collector.py`
- **Severity:** Medium
- **Location:**
  - `agent/collector.py:49-51` (`SUDO_RE` with `.*` backtracking)
  - `agent/collector.py:116-263` (`parse_auth_log_line`, `parse_ufw_log_line`, `parse_ss_output`)
  - `agent/collector.py:520-561` (`save_state`, `read_new_lines`)
  - `agent/collector.py:615-632` (`post_batch`)
- **Description & Impact:**
  1. `SUDO_RE` uses `.*COMMAND=` across unbounded strings, risking polynomial/quadratic backtracking on long lines containing repeated separators without `COMMAND=`.
  2. `read_new_lines()` calls `handle.readlines()` with no line-length cap or batch cap, exposing the agent to memory exhaustion on giant/corrupted log lines.
  3. Parsers do not strip null bytes (`\x00`), control characters, or validate IP addresses (`ipaddress.ip_address`) and port ranges (`0..65535`).
  4. `post_batch()` relies on implicit `urlopen()` defaults without explicitly enforcing `https://`/`http://` scheme checks and explicit `ssl.create_default_context()` TLS verification (plus optional `--ca-cert`).
  5. `save_state()` writes state files with default permissions instead of `0o600`.
- **Planned Fix:** Cap log lines at `4096` chars and reads at `5000` lines per batch; replace `SUDO_RE` backtracking with linear bounded matching; strip null bytes and control characters; validate IPs via `ipaddress.ip_address` and ports `0..65535`; enforce explicit `ssl.create_default_context()` TLS verification and URL scheme validation in `post_batch`; `chmod 0o600` on the saved state file.
- **Status:** Fixed (Verified)

---

### [FINDING-12] Unvalidated Container IDs & Unbounded Output in `agent/collector.py` Subprocess Calls
- **Severity:** Medium
- **Location:**
  - `agent/collector.py:324-338` (`_run_cmd`)
  - `agent/collector.py:431-435` (`collect_docker_containers`)
- **Description & Impact:** `_run_cmd` invokes subprocesses with `shell=False` (safe), but passes container IDs parsed from `docker ps` directly into `["docker", "inspect", *ids]` without `--` argument separation or hex-ID regex validation, and reads unbounded stdout into memory.
- **Planned Fix:** Validate every container ID against `^[a-fA-F0-9]{12,64}$`, pass `--` before IDs in `["docker", "inspect", "--", *ids]`, explicitly pass `shell=False` and `LC_ALL=C`, and truncate subprocess output above `2 MiB`.
- **Status:** Fixed (Verified)

---

### [FINDING-13] Potential Internal Error & Path Leakage in API Error Responses
- **Severity:** Medium
- **Location:**
  - `src/app/api/ingest/route.ts:75-78`
  - `src/lib/rules-engine.ts:243-247`
  - All `src/app/api/*/route.ts` lacking top-level `try/catch`
- **Description & Impact:** `POST /api/ingest` returns raw `err.message` on `catch` (which could include SQLite error strings or filesystem paths), and other API routes lack top-level exception handlers. `dispatchWebhook` also stores raw exception messages in `webhook_deliveries.response_body`.
- **Planned Fix:** Add `safeApiError(err, status)` in `src/lib/http-security.ts` returning generic client messages (`"Internal server error"` / `"Invalid request"`) without stack traces, paths, or SQLite schema details, and sanitize internal file paths/URLs from recorded webhook error strings.
- **Status:** Fixed (Verified)

---

### [FINDING-14] Unvalidated IP Interpolation in CLI Remediation Commands & Deprecated Clipboard Fallback
- **Severity:** Low
- **Location:**
  - `src/components/SshClient.tsx:242-243,435`
  - `src/components/FirewallClient.tsx:269,418`
  - `src/components/TopologyClient.tsx:599-605`
  - `src/components/CopyCommandButton.tsx:30-40`
- **Description & Impact:** Remediation buttons interpolate `source_ip` directly into `sudo ufw deny from ${ip} to any` and `sudo fail2ban-client set sshd banip ${ip}` strings. If a non-IP string ever reached the database, copying and pasting the command into a root shell could execute injected shell tokens.
- **Planned Fix:** Enforce strict IPv4/IPv6 validation on ingestion (`Zod`) AND validate `isValidIpLiteral(ip)` in `src/lib/network.ts` (`buildUfwDenyCommand`, `buildFail2BanCommand`) before rendering UFW/Fail2Ban shell commands across `SshClient.tsx`, `FirewallClient.tsx`, and `TopologyClient.tsx`; remove deprecated `document.execCommand("copy")` fallback in `CopyCommandButton.tsx`.
- **Status:** Fixed (Verified)

---

## Verification & Regression Coverage

Automated regression suites and build checks added and executed after all patches:

- **Next.js / API / Security Helpers (`npm test` -> `tests/security-api.test.ts`):** 15/15 tests passed
  - Fail-closed `401 Unauthorized` across `/api/ingest`, `/api/overview`, `/api/ssh`, `/api/firewall`, `/api/infrastructure`, `/api/topology`, `/api/rules`, `/api/webhooks`, `/api/settings`, `/api/search`, `/api/simulator`, and `/api/events/[id]` on missing, blank, or invalid `X-API-Key`, and when `LABWATCH_API_KEY` is unset or whitespace-only
  - Constant-time key verification (`SHA-256` + `crypto.timingSafeEqual`), collector key scoping (`POST /api/ingest` only + revocation), and `HttpOnly; SameSite=Strict` session cookies with CSRF `Origin`/`Host` enforcement on mutations plus `POST`/`DELETE /api/auth/session`
  - Read-only fail-closed Settings enforcement (`PATCH /api/settings` rejects `{ requireApiKey: false }` with `400`, `GET /api/settings` reports `requireApiKey: true`) and proxy-header trust gating (`LABWATCH_TRUST_PROXY=true`)
  - Bounded JSON reading (`413 Payload Too Large` > `1 MiB` ingest / `128 KiB` admin), strict `.strict()` Zod schemas (`400 Bad Request`), and `429 Too Many Requests` rate limiting with `Retry-After`
  - Parameterized SQLite storage of untrusted XSS/SQLi payloads, `0700`/`0600` database directory & file modes, OWASP CSV formula neutralization (`sanitizeCsvCell`), IP-validated CLI command builders, SSRF & CRLF header injection prevention, masked webhook responses, `next.config.ts` security headers, and `safeApiError` redaction
- **Python Collector (`pytest -v agent/test_collector.py`):** 7/7 tests passed
  - Syslog/ISO `auth.log`, `ufw.log`, and `ss -tulnp` parsing, ReDoS resilience on 64 KiB crafted `sudo` lines, non-UTF-8 / NUL / oversized line truncation & tail draining, `0o600` atomic state file persistence, `shell=False` + `--` container-ID validation, URL scheme checks, and strict `ssl.CERT_REQUIRED` + hostname TLS verification
- **Static Checks & Production Build:** `python3 -m py_compile agent/collector.py`, `npx tsc --noEmit`, `npm run lint`, and `npm run build` all exited cleanly with status `0`

---

## Post-Audit Follow-Up Hardening (2026-12-22)

Following a secondary audit of the GitHub repository and tracked files, the following privacy, OPSEC, and defense-in-depth improvements were applied:

1. **Pre-Seeded API Key Removal (`src/lib/seed.ts`, `src/lib/db.ts`):** Removed the legacy pre-seeded `lw_live_seed` collector key placeholder and added startup cleanup (`DELETE FROM api_keys WHERE key_prefix = 'lw_live_seed'`) for existing databases.
2. **Demo Data & Documentation Hygiene (`src/lib/seed.ts`, `src/lib/simulator.ts`, `src/lib/rules-engine.ts`, `README.md`, `tests/security-api.test.ts`):**
   - Replaced private LAN IPs (`192.168.178.*`), real third-party public IPv4 literals, and personal usernames with RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and generic `labadmin` usernames.
   - Replaced sample Discord/Slack webhook URLs with RFC 2606 `.example.invalid` placeholder URLs (while keeping `isPlaceholderUrl` backward compatible with legacy placeholder tokens).
   - Updated `README.md` to accurately document fail-closed authentication, v2 features, clean-start options, and the hardened `systemd` unit matching `agent/labwatch-collector.service`.
3. **Login/Logout CSRF & Cookie Parity (`src/app/api/auth/session/route.ts`, `src/lib/auth.ts`):** Exported `isSameOriginForCookieMutation` and enforced same-origin checks on both `POST` and `DELETE /api/auth/session`, added rate limiting to `DELETE`, and matched `secure` cookie flags when clearing sessions.
4. **Proxy Header Trust Gating & Bounded Rate-Limit Store (`src/lib/http-security.ts`, `src/lib/auth.ts`):** Restricted trust of `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`, and `X-Forwarded-Proto` behind explicit `LABWATCH_TRUST_PROXY=true`, and added oldest-entry eviction when the in-memory rate-limit store exceeds 5,000 entries.
5. **Fail-Closed Settings UI & Strict Schema (`src/components/SettingsClient.tsx`, `src/app/api/settings/route.ts`, `src/lib/validation.ts`):** Removed the misleading `Require X-API-Key: ON/OFF` toggle button in favor of a read-only `AUTH: FAIL-CLOSED (ENFORCED)` status badge, locked `apiAuth.requireApiKey` to `true`, and removed `requireApiKey` from `SettingsPatchSchema` so `{ requireApiKey: false }` is rejected with `400`.
6. **Deployment Controls (`src/lib/db.ts`, `docker-compose.yml`, `.env.example`):** Added `LABWATCH_SEED_DEMO=false` for clean production starts without demo rows, alongside the configurable `LABWATCH_NO_NEW_PRIVILEGES` flag for Ubuntu Snap Docker compatibility.
