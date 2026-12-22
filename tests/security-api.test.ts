import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

const TEST_MASTER_KEY = "lw_test_master_key_0123456789abcdef0123456789abcdef";

let tmpDir = "";
let dbPath = "";

describe("LabWatch API & Security Regression Suite", () => {
  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "labwatch-sec-test-"));
    dbPath = path.join(tmpDir, "labwatch-test.db");
    process.env.LABWATCH_DB_PATH = dbPath;
    process.env.LABWATCH_API_KEY = TEST_MASTER_KEY;
    process.env.LABWATCH_DISABLE_RATE_LIMIT = "1";
    globalThis.__labwatchDb?.close();
    globalThis.__labwatchDb = undefined;
  });

  beforeEach(async () => {
    process.env.LABWATCH_API_KEY = TEST_MASTER_KEY;
    process.env.LABWATCH_DISABLE_RATE_LIMIT = "1";
    const { resetRateLimits } = await import("@/lib/http-security");
    resetRateLimits();
  });

  afterAll(() => {
    try {
      globalThis.__labwatchDb?.close();
    } catch {
      // ignore close errors
    }
    globalThis.__labwatchDb = undefined;
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  describe("1. Authentication, fail-closed checks, constant-time compare & key scoping", () => {
    it("rejects missing, empty, and invalid X-API-Key across mutating and sensitive read routes", async () => {
      const ingest = await import("@/app/api/ingest/route");
      const overview = await import("@/app/api/overview/route");
      const ssh = await import("@/app/api/ssh/route");
      const firewall = await import("@/app/api/firewall/route");
      const infra = await import("@/app/api/infrastructure/route");
      const topology = await import("@/app/api/topology/route");
      const rules = await import("@/app/api/rules/route");
      const webhooks = await import("@/app/api/webhooks/route");
      const settings = await import("@/app/api/settings/route");
      const search = await import("@/app/api/search/route");
      const simulator = await import("@/app/api/simulator/route");
      const eventsId = await import("@/app/api/events/[id]/route");

      const badHeadersList: Array<Record<string, string>> = [
        {},
        { "X-API-Key": "" },
        { "X-API-Key": "   " },
        { "X-API-Key": "wrong_key_attempt" },
      ];

      for (const headers of badHeadersList) {
        const rIngest = await ingest.POST(
          new Request("http://localhost/api/ingest", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...headers },
            body: JSON.stringify({ hostname: "h1", ssh: [] }),
          })
        );
        expect(rIngest.status).toBe(401);

        const rOverview = await overview.GET(
          new Request("http://localhost/api/overview", { headers })
        );
        expect(rOverview.status).toBe(401);

        const rSsh = await ssh.GET(new Request("http://localhost/api/ssh", { headers }));
        expect(rSsh.status).toBe(401);

        const rFw = await firewall.GET(new Request("http://localhost/api/firewall", { headers }));
        expect(rFw.status).toBe(401);

        const rInfra = await infra.GET(
          new Request("http://localhost/api/infrastructure", { headers })
        );
        expect(rInfra.status).toBe(401);

        const rTopo = await topology.GET(
          new Request("http://localhost/api/topology", { headers })
        );
        expect(rTopo.status).toBe(401);

        const rRules = await rules.GET(new Request("http://localhost/api/rules", { headers }));
        expect(rRules.status).toBe(401);

        const rWebhooks = await webhooks.GET(
          new Request("http://localhost/api/webhooks", { headers })
        );
        expect(rWebhooks.status).toBe(401);

        const rSettings = await settings.GET(
          new Request("http://localhost/api/settings", { headers })
        );
        expect(rSettings.status).toBe(401);

        const rSearch = await search.GET(
          new Request("http://localhost/api/search", { headers })
        );
        expect(rSearch.status).toBe(401);

        const rSim = await simulator.POST(
          new Request("http://localhost/api/simulator", {
            method: "POST",
            headers: { "Content-Type": "application/json", ...headers },
            body: JSON.stringify({ enabled: true }),
          })
        );
        expect(rSim.status).toBe(401);

        const rEvt = await eventsId.PATCH(
          new Request("http://localhost/api/events/1", {
            method: "PATCH",
            headers: { "Content-Type": "application/json", ...headers },
            body: JSON.stringify({ status: "Acknowledged" }),
          }),
          { params: Promise.resolve({ id: "1" }) }
        );
        expect(rEvt.status).toBe(401);
      }
    });

    it("fails closed when LABWATCH_API_KEY env var is missing or whitespace-only", async () => {
      const ingest = await import("@/app/api/ingest/route");
      const overview = await import("@/app/api/overview/route");
      const session = await import("@/app/api/auth/session/route");

      for (const envVal of ["", "   "]) {
        process.env.LABWATCH_API_KEY = envVal;

        const resIngest = await ingest.POST(
          new Request("http://localhost/api/ingest", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-API-Key": TEST_MASTER_KEY,
            },
            body: JSON.stringify({ hostname: "h1", ssh: [] }),
          })
        );
        expect(resIngest.status).toBe(401);

        const resOv = await overview.GET(
          new Request("http://localhost/api/overview", {
            headers: { "X-API-Key": TEST_MASTER_KEY },
          })
        );
        expect(resOv.status).toBe(401);

        const resSessGet = await session.GET(new Request("http://localhost/api/auth/session"));
        const sessJson = (await resSessGet.json()) as {
          authenticated: boolean;
          configured: boolean;
        };
        expect(sessJson).toEqual({ authenticated: false, configured: false });
      }
    });

    it("keeps /api/health unauthenticated without leaking internal details", async () => {
      const health = await import("@/app/api/health/route");
      const res = await health.GET();
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body).toEqual({ status: "ok" });
      expect(body).not.toHaveProperty("dbPath");
    });

    it("verifies constant-time helper handles equal, unequal, and mismatched-length secrets", async () => {
      const { constantTimeEqualSecret } = await import("@/lib/auth");
      expect(constantTimeEqualSecret(TEST_MASTER_KEY, TEST_MASTER_KEY)).toBe(true);
      expect(constantTimeEqualSecret("short", TEST_MASTER_KEY)).toBe(false);
      expect(constantTimeEqualSecret("", TEST_MASTER_KEY)).toBe(false);
      expect(
        constantTimeEqualSecret(TEST_MASTER_KEY.slice(0, -1) + "X", TEST_MASTER_KEY)
      ).toBe(false);
    });

    it("scopes collector API keys strictly to POST /api/ingest and revokes cleanly", async () => {
      const { getDb } = await import("@/lib/db");
      const apiKeysRoute = await import("@/app/api/settings/api-keys/route");
      const ingest = await import("@/app/api/ingest/route");
      const settings = await import("@/app/api/settings/route");
      const rules = await import("@/app/api/rules/route");

      const initialKeyCount = (
        getDb().prepare(`SELECT COUNT(*) AS cnt FROM api_keys`).get() as { cnt: number }
      ).cnt;
      expect(initialKeyCount).toBe(0);

      const createRes = await apiKeysRoute.POST(
        new Request("http://localhost/api/settings/api-keys", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({ name: "edge-pi01" }),
        })
      );
      expect(createRes.status).toBe(201);
      const createdJson = (await createRes.json()) as {
        apiKey: string;
        record: { id: number };
      };
      expect(createdJson.apiKey.startsWith("lw_live_")).toBe(true);

      // Collector key works on /api/ingest
      const ingestOk = await ingest.POST(
        new Request("http://localhost/api/ingest", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": createdJson.apiKey,
          },
          body: JSON.stringify({
            hostname: "edge-pi01",
            ssh: [],
          }),
        })
      );
      expect(ingestOk.status).toBe(200);

      // Collector key is rejected on admin endpoints
      const settingsDenied = await settings.GET(
        new Request("http://localhost/api/settings", {
          headers: { "X-API-Key": createdJson.apiKey },
        })
      );
      expect(settingsDenied.status).toBe(401);

      const rulesDenied = await rules.POST(
        new Request("http://localhost/api/rules", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": createdJson.apiKey,
          },
          body: JSON.stringify({
            name: "Should fail",
            rule_type: "ssh_threshold",
            threshold: 5,
            window_minutes: 5,
            severity: "High",
          }),
        })
      );
      expect(rulesDenied.status).toBe(401);

      // Revoke collector key and verify ingest rejects it
      const revokeRes = await apiKeysRoute.DELETE(
        new Request("http://localhost/api/settings/api-keys", {
          method: "DELETE",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({ id: createdJson.record.id }),
        })
      );
      expect(revokeRes.status).toBe(200);

      const ingestRevoked = await ingest.POST(
        new Request("http://localhost/api/ingest", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": createdJson.apiKey,
          },
          body: JSON.stringify({ hostname: "edge-pi01", ssh: [] }),
        })
      );
      expect(ingestRevoked.status).toBe(401);
    });

    it("issues HttpOnly SameSite=Strict session cookie and blocks cross-origin cookie mutations", async () => {
      const session = await import("@/app/api/auth/session/route");
      const rules = await import("@/app/api/rules/route");

      const loginBad = await session.POST(
        new Request("http://localhost/api/auth/session", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ apiKey: "bad-key" }),
        })
      );
      expect(loginBad.status).toBe(401);

      const loginOk = await session.POST(
        new Request("http://localhost/api/auth/session", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ apiKey: TEST_MASTER_KEY }),
        })
      );
      expect(loginOk.status).toBe(200);
      const setCookie = loginOk.headers.get("set-cookie") || "";
      expect(setCookie).toContain("labwatch_session=");
      expect(setCookie.toLowerCase()).toContain("httponly");
      expect(setCookie.toLowerCase()).toContain("samesite=strict");

      const cookiePair = setCookie.split(";")[0];

      // Cross-origin POST using session cookie must be blocked with 403
      const csrfAttempt = await rules.POST(
        new Request("http://localhost:3000/api/rules", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: cookiePair,
            Host: "localhost:3000",
            Origin: "https://attacker.example",
          },
          body: JSON.stringify({
            name: "CSRF Rule",
            rule_type: "ssh_threshold",
            threshold: 5,
            window_minutes: 5,
            severity: "High",
          }),
        })
      );
      expect(csrfAttempt.status).toBe(403);

      // Same-origin GET succeeds
      const sameOriginGet = await rules.GET(
        new Request("http://localhost:3000/api/rules", {
          headers: { Cookie: cookiePair, Host: "localhost:3000" },
        })
      );
      expect(sameOriginGet.status).toBe(200);

      // Cross-origin POST login CSRF must be blocked with 403
      const loginCsrf = await session.POST(
        new Request("http://localhost:3000/api/auth/session", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Host: "localhost:3000",
            Origin: "https://attacker.example",
          },
          body: JSON.stringify({ apiKey: TEST_MASTER_KEY }),
        })
      );
      expect(loginCsrf.status).toBe(403);

      // Cross-origin DELETE logout CSRF must be blocked with 403
      const logoutCsrf = await session.DELETE(
        new Request("http://localhost:3000/api/auth/session", {
          method: "DELETE",
          headers: {
            Cookie: cookiePair,
            Host: "localhost:3000",
            Origin: "https://attacker.example",
          },
        })
      );
      expect(logoutCsrf.status).toBe(403);

      // Same-origin DELETE succeeds and clears session cookie
      const logoutOk = await session.DELETE(
        new Request("http://localhost:3000/api/auth/session", {
          method: "DELETE",
          headers: {
            Cookie: cookiePair,
            Host: "localhost:3000",
            Origin: "http://localhost:3000",
          },
        })
      );
      expect(logoutOk.status).toBe(200);
      const clearedCookie = logoutOk.headers.get("set-cookie") || "";
      expect(clearedCookie).toContain("labwatch_session=;");
      expect(clearedCookie.toLowerCase()).toContain("max-age=0");
    });

    it("rejects disabling requireApiKey via PATCH /api/settings and ignores untrusted proxy headers", async () => {
      const settings = await import("@/app/api/settings/route");
      const { getClientIdentifier } = await import("@/lib/http-security");

      const patchDisable = await settings.PATCH(
        new Request("http://localhost/api/settings", {
          method: "PATCH",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({ requireApiKey: false }),
        })
      );
      expect(patchDisable.status).toBe(400);

      const getSettings = await settings.GET(
        new Request("http://localhost/api/settings", {
          headers: { "X-API-Key": TEST_MASTER_KEY },
        })
      );
      expect(getSettings.status).toBe(200);
      const settingsJson = (await getSettings.json()) as {
        apiAuth: { requireApiKey: boolean };
      };
      expect(settingsJson.apiAuth.requireApiKey).toBe(true);

      const prevTrustProxy = process.env.LABWATCH_TRUST_PROXY;
      try {
        delete process.env.LABWATCH_TRUST_PROXY;
        const spoofedReq = new Request("http://localhost/api/overview", {
          headers: {
            "X-Forwarded-For": "203.0.113.99",
            "X-Real-IP": "198.51.100.77",
          },
        });
        expect(getClientIdentifier(spoofedReq)).toBe("direct");

        process.env.LABWATCH_TRUST_PROXY = "false";
        expect(getClientIdentifier(spoofedReq)).toBe("direct");

        process.env.LABWATCH_TRUST_PROXY = "true";
        expect(getClientIdentifier(spoofedReq)).toBe("203.0.113.99");
      } finally {
        if (prevTrustProxy === undefined) {
          delete process.env.LABWATCH_TRUST_PROXY;
        } else {
          process.env.LABWATCH_TRUST_PROXY = prevTrustProxy;
        }
      }
    });
  });

  describe("2. Input validation, payload caps & rate limiting", () => {
    it("rejects malformed JSON and oversized >1 MiB ingest payloads with 400/413", async () => {
      const ingest = await import("@/app/api/ingest/route");

      const malformedRes = await ingest.POST(
        new Request("http://localhost/api/ingest", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: "{not valid json",
        })
      );
      expect(malformedRes.status).toBe(400);

      const bigString = "A".repeat(1_100_000);
      const bigBodyRes = await ingest.POST(
        new Request("http://localhost/api/ingest", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({ hostname: "h1", extra: bigString }),
        })
      );
      expect(bigBodyRes.status).toBe(413);

      const headerClaimRes = await ingest.POST(
        new Request("http://localhost/api/ingest", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Content-Length": "99999999",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({ hostname: "h1", ssh: [] }),
        })
      );
      expect(headerClaimRes.status).toBe(413);
    });

    it("rejects strict Zod schema violations on POST /api/ingest", async () => {
      const ingest = await import("@/app/api/ingest/route");

      const invalidPayloads: unknown[] = [
        // Extra unknown property (.strict())
        { hostname: "web-01", unexpectedField: true, ssh: [] },
        // Invalid source_ip command injection attempt
        {
          hostname: "web-01",
          ssh: [{ event_type: "failed_password", username: "root", source_ip: "203.0.113.8;id", port: 22 }],
        },
        // Out-of-bounds port
        {
          hostname: "web-01",
          ports: [{ protocol: "tcp", bind_address: "0.0.0.0", port: 99999, process_name: "node" }],
        },
        // Mismatched single-typed event payload
        {
          hostname: "web-01",
          type: "ssh",
          events: [{ action: "BLOCK", source_ip: "203.0.113.5", dest_port: 22 }],
        },
      ];

      for (const payload of invalidPayloads) {
        const res = await ingest.POST(
          new Request("http://localhost/api/ingest", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-API-Key": TEST_MASTER_KEY,
            },
            body: JSON.stringify(payload),
          })
        );
        expect(res.status).toBe(400);
      }
    });

    it("enforces rate limiting with 429 and Retry-After header", async () => {
      process.env.LABWATCH_DISABLE_RATE_LIMIT = "0";
      const { checkRateLimit } = await import("@/lib/http-security");

      expect(checkRateLimit("test-bucket", "198.51.100.7", 2, 60_000).allowed).toBe(true);
      expect(checkRateLimit("test-bucket", "198.51.100.7", 2, 60_000).allowed).toBe(true);
      const third = checkRateLimit("test-bucket", "198.51.100.7", 2, 60_000);
      expect(third.allowed).toBe(false);
      if (!third.allowed) {
        expect(third.response.status).toBe(429);
        expect(Number(third.response.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);
      }
    });
  });

  describe("3. Injection mitigation, CSV neutralization, SQLite permissions & SSRF", () => {
    it("stores untrusted SQL/XSS payloads via parameterized queries without injection or CLI breakout", async () => {
      const ingest = await import("@/app/api/ingest/route");
      const { getDb } = await import("@/lib/db");
      const { buildFail2BanCommand, buildUfwDenyCommand } = await import("@/lib/network");

      const xssUser = `admin' OR 1=1--;<script>alert(1)</script>`;
      const xssContainer = `app<img src=x onerror=alert(1)>`;

      const res = await ingest.POST(
        new Request("http://localhost/api/ingest", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({
            hostname: "audit-node-01",
            ssh: [
              {
                event_type: "failed_password",
                username: xssUser,
                source_ip: "198.51.100.42",
                port: 51000,
              },
            ],
            docker: [
              {
                container_id: "abcdef123456",
                name: xssContainer,
                image: "nginx:alpine",
                status: "running",
                ports: ["127.0.0.1:8080->80/tcp"],
              },
            ],
          }),
        })
      );
      expect(res.status).toBe(200);

      const db = getDb();
      const sshRow = db
        .prepare(`SELECT username FROM ssh_events WHERE hostname = ? ORDER BY id DESC LIMIT 1`)
        .get("audit-node-01") as { username: string } | undefined;
      expect(sshRow?.username).toBe(xssUser);

      const dockerRow = db
        .prepare(`SELECT name FROM docker_containers WHERE hostname = ? AND container_id = ?`)
        .get("audit-node-01", "abcdef123456") as { name: string } | undefined;
      expect(dockerRow?.name).toBe(xssContainer);

      // Command builders accept only strict IP literals
      expect(buildUfwDenyCommand("198.51.100.42")).toBe("sudo ufw deny from 198.51.100.42 to any");
      expect(buildFail2BanCommand("2001:db8::1")).toBe("sudo fail2ban-client set sshd banip 2001:db8::1");
      expect(buildUfwDenyCommand("198.51.100.42; rm -rf /")).toBeNull();
      expect(buildFail2BanCommand("$(whoami)")).toBeNull();

      // Verify restrictive SQLite DB file & directory POSIX permissions (0700 dir / 0600 db)
      const dirMode = fs.statSync(path.dirname(dbPath)).mode & 0o777;
      const fileMode = fs.statSync(dbPath).mode & 0o777;
      expect(dirMode & 0o077).toBe(0);
      expect(fileMode & 0o077).toBe(0);
    });

    it("neutralizes OWASP CSV formula injection prefixes and strips NUL/control bytes", async () => {
      const { sanitizeCsvCell } = await import("@/lib/export");
      expect(sanitizeCsvCell("=cmd|'/C calc'!A0")).toBe("'=cmd|'/C calc'!A0");
      expect(sanitizeCsvCell("=SUM(1,2)")).toBe(`"'=SUM(1,2)"`);
      expect(sanitizeCsvCell("+SUM(1,2)")).toBe(`"'+SUM(1,2)"`);
      expect(sanitizeCsvCell("-1+1")).toBe("'-1+1");
      expect(sanitizeCsvCell("@SUM(1,1)")).toBe(`"'@SUM(1,1)"`);
      expect(sanitizeCsvCell("  =1+1")).toBe("'  =1+1");
      expect(sanitizeCsvCell("safe\x00value\x1b[31m")).toBe("safevalue[31m");
    });

    it("blocks private/loopback/metadata SSRF webhook URLs, header injection, and masks secrets in API reads", async () => {
      const webhooks = await import("@/app/api/webhooks/route");
      const webhooksTest = await import("@/app/api/webhooks/test/route");

      const ssrfUrls = [
        "http://127.0.0.1:8080/hook",
        "http://localhost:3000/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/admin",
        "http://[::1]:8000/hook",
        "file:///etc/passwd",
        "https://user:secret@discord.com/api/webhooks/123",
      ];

      for (const badUrl of ssrfUrls) {
        const res = await webhooks.POST(
          new Request("http://localhost/api/webhooks", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-API-Key": TEST_MASTER_KEY,
            },
            body: JSON.stringify({
              name: "Bad Hook",
              provider: "generic",
              url: badUrl,
            }),
          })
        );
        expect(res.status).toBe(400);
      }

      // Header injection must be blocked
      const crlfRes = await webhooks.POST(
        new Request("http://localhost/api/webhooks", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({
            name: "CRLF Hook",
            provider: "generic",
            url: "https://hooks.example.com/services/secret-token-xyz",
            secret_header: "X-Auth: abc\r\nX-Injected: pwned",
          }),
        })
      );
      expect(crlfRes.status).toBe(400);

      // Valid public webhook creation hides secret_header and masks url on API output
      const goodRes = await webhooks.POST(
        new Request("http://localhost/api/webhooks", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({
            name: "Ops Public Hook",
            provider: "slack",
            url: "https://hooks.example.com/services/T00/B00/VERY_SECRET_TOKEN",
            secret_header: "X-Webhook-Secret: super-secret-value",
          }),
        })
      );
      expect(goodRes.status).toBe(201);
      const created = (await goodRes.json()) as {
        webhook: Record<string, unknown>;
      };
      expect(created.webhook).not.toHaveProperty("url");
      expect(created.webhook).not.toHaveProperty("secret_header");
      expect(created.webhook.has_secret_header).toBe(true);
      expect(String(created.webhook.url_masked)).not.toContain("VERY_SECRET_TOKEN");

      // Ad-hoc SSRF testing without registered webhookId is rejected
      const adhocTestRes = await webhooksTest.POST(
        new Request("http://localhost/api/webhooks/test", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": TEST_MASTER_KEY,
          },
          body: JSON.stringify({
            provider: "generic",
            url: "http://169.254.169.254/latest/meta-data/",
          }),
        })
      );
      expect(adhocTestRes.status).toBe(400);
    });
  });

  describe("4. HTTP security headers & sanitized API error responses", () => {
    it("configures CSP, X-Frame-Options, nosniff, and disables X-Powered-By in next.config.ts", async () => {
      const nextConfigMod = await import("../next.config");
      const cfg = nextConfigMod.default;
      expect(cfg.poweredByHeader).toBe(false);
      expect(typeof cfg.headers).toBe("function");
      const rules = await cfg.headers!();
      const rootRule = rules.find((r) => r.source === "/(.*)");
      expect(rootRule).toBeDefined();
      const headerMap = new Map(rootRule!.headers.map((h) => [h.key, h.value]));
      expect(headerMap.get("X-Frame-Options")).toBe("DENY");
      expect(headerMap.get("X-Content-Type-Options")).toBe("nosniff");
      expect(headerMap.get("Referrer-Policy")).toBe("strict-origin-when-cross-origin");
      expect(headerMap.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
      expect(headerMap.get("Content-Security-Policy")).toContain("object-src 'none'");
    });

    it("never leaks stack traces, SQLite schemas, or file paths via safeApiError", async () => {
      const { safeApiError } = await import("@/lib/http-security");
      const res = safeApiError(
        new Error("SQLITE_ERROR: no such table /app/data/labwatch.db"),
        500,
        "Database operation failed"
      );
      expect(res.status).toBe(500);
      const body = (await res.json()) as { error: string };
      expect(body.error).toBe("Database operation failed");
      expect(JSON.stringify(body)).not.toContain("SQLITE_ERROR");
      expect(JSON.stringify(body)).not.toContain("/app/data/labwatch.db");
    });
  });
});
