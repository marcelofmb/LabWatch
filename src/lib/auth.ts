import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { getDb } from "./db";

export const SESSION_COOKIE_NAME = "labwatch_session";
const SESSION_TTL_SECONDS = 8 * 60 * 60;

export function getMasterApiKey(): string | null {
  const key = (process.env.LABWATCH_API_KEY || "").trim();
  return key.length > 0 ? key : null;
}

export function sha256Buffer(value: string): Buffer {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

export function constantTimeEqualSecret(provided: string, expected: string): boolean {
  if (!provided || !expected) return false;
  const a = sha256Buffer(provided);
  const b = sha256Buffer(expected);
  return crypto.timingSafeEqual(a, b);
}

export function constantTimeEqualHex(hexA: string, hexB: string): boolean {
  if (hexA.length !== 64 || hexB.length !== 64) return false;
  const a = Buffer.from(hexA, "hex");
  const b = Buffer.from(hexB, "hex");
  if (a.length !== 32 || b.length !== 32) return false;
  return crypto.timingSafeEqual(a, b);
}

function deriveSessionHmacKey(masterKey: string): Buffer {
  return crypto.createHmac("sha256", masterKey).update("labwatch-session-v1").digest();
}

export function createSessionToken(masterKey: string, ttlSeconds = SESSION_TTL_SECONDS): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = JSON.stringify({ iat: nowSec, exp: nowSec + ttlSeconds });
  const payloadB64 = Buffer.from(payload, "utf8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", deriveSessionHmacKey(masterKey))
    .update(payloadB64)
    .digest("base64url");
  return `${payloadB64}.${sig}`;
}

export function verifySessionToken(token: string, masterKey: string): boolean {
  if (!token || !masterKey) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [payloadB64, providedSig] = parts;
  if (!payloadB64 || !providedSig) return false;

  const expectedSig = crypto
    .createHmac("sha256", deriveSessionHmacKey(masterKey))
    .update(payloadB64)
    .digest("base64url");

  if (!constantTimeEqualSecret(providedSig, expectedSig)) {
    return false;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as {
      iat?: unknown;
      exp?: unknown;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    return (
      typeof parsed.exp === "number" &&
      typeof parsed.iat === "number" &&
      parsed.exp > nowSec &&
      parsed.iat <= nowSec + 60
    );
  } catch {
    return false;
  }
}

export function parseCookieValue(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  const pairs = cookieHeader.split(";");
  for (const pair of pairs) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    if (key === name) {
      try {
        return decodeURIComponent(pair.slice(idx + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function isSameOriginForCookieMutation(request: Request): boolean {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return true;
  }
  const origin = request.headers.get("origin");
  if (!origin) {
    // Allow same-origin requests without Origin only when Sec-Fetch-Site isn't cross-site
    const fetchSite = request.headers.get("sec-fetch-site");
    return fetchSite !== "cross-site";
  }
  const trustProxy = process.env.LABWATCH_TRUST_PROXY === "true";
  const expectedHost = trustProxy
    ? request.headers.get("x-forwarded-host") || request.headers.get("host")
    : request.headers.get("host");
  if (!expectedHost) return false;
  try {
    return new URL(origin).host === expectedHost;
  } catch {
    return false;
  }
}

function matchCollectorApiKey(provided: string): number | null {
  const db = getDb();
  const rows = db
    .prepare(`SELECT id, key_hash FROM api_keys WHERE revoked = 0`)
    .all() as Array<{ id: number; key_hash: string }>;

  const providedHex = crypto.createHash("sha256").update(provided, "utf8").digest("hex");
  let matchedId: number | null = null;
  for (const row of rows) {
    if (constantTimeEqualHex(providedHex, row.key_hash)) {
      matchedId = row.id;
    }
  }

  if (matchedId !== null) {
    db.prepare(`UPDATE api_keys SET last_used_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      matchedId
    );
  }
  return matchedId;
}

export type AuthSuccess = {
  ok: true;
  method: "master_key" | "collector_key" | "session_cookie";
  keyId?: number;
};

export type AuthResult = AuthSuccess | { ok: false; response: NextResponse };

export function requireApiAuth(
  request: Request,
  options: { allowCollectorKey?: boolean; allowSessionCookie?: boolean } = {}
): AuthResult {
  const { allowCollectorKey = false, allowSessionCookie = true } = options;
  const unauthorized = () =>
    NextResponse.json(
      { error: "Unauthorized: valid X-API-Key or authenticated session required" },
      { status: 401 }
    );

  // Fail closed if LABWATCH_API_KEY is unset or blank
  const masterKey = getMasterApiKey();
  if (!masterKey) {
    return { ok: false, response: unauthorized() };
  }

  const hasApiKeyHeader = request.headers.has("x-api-key");
  if (hasApiKeyHeader) {
    const provided = (request.headers.get("x-api-key") || "").trim();
    if (!provided) {
      return { ok: false, response: unauthorized() };
    }
    if (constantTimeEqualSecret(provided, masterKey)) {
      return { ok: true, method: "master_key" };
    }
    if (allowCollectorKey) {
      const matchedId = matchCollectorApiKey(provided);
      if (matchedId !== null) {
        return { ok: true, method: "collector_key", keyId: matchedId };
      }
    }
    return { ok: false, response: unauthorized() };
  }

  if (allowSessionCookie) {
    const token = parseCookieValue(request.headers.get("cookie"), SESSION_COOKIE_NAME);
    if (token && verifySessionToken(token, masterKey)) {
      if (!isSameOriginForCookieMutation(request)) {
        return {
          ok: false,
          response: NextResponse.json({ error: "Forbidden: cross-origin mutation rejected" }, { status: 403 }),
        };
      }
      return { ok: true, method: "session_cookie" };
    }
  }

  return { ok: false, response: unauthorized() };
}
