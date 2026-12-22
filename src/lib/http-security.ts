import dns from "node:dns/promises";
import net from "node:net";
import { NextResponse } from "next/server";

export const DEFAULT_ADMIN_MAX_BYTES = 128 * 1024; // 128 KiB
export const INGEST_MAX_BYTES = 1024 * 1024; // 1 MiB

interface RateBucket {
  count: number;
  resetAt: number;
}

declare global {
  var __labwatchRateLimits: Map<string, RateBucket> | undefined;
}

function getRateStore(): Map<string, RateBucket> {
  if (!globalThis.__labwatchRateLimits) {
    globalThis.__labwatchRateLimits = new Map<string, RateBucket>();
  }
  return globalThis.__labwatchRateLimits;
}

export function resetRateLimits(): void {
  globalThis.__labwatchRateLimits?.clear();
}

export function getClientIdentifier(request: Request): string {
  if (process.env.LABWATCH_TRUST_PROXY === "true") {
    const forwarded = request.headers.get("x-forwarded-for");
    if (forwarded) {
      const first = forwarded.split(",")[0]?.trim();
      if (first) return first;
    }
    const realIp = request.headers.get("x-real-ip")?.trim();
    if (realIp) return realIp;
  }
  return "direct";
}

export function checkRateLimit(
  bucketName: string,
  clientKey: string,
  maxRequests: number,
  windowMs: number
): { allowed: true } | { allowed: false; response: NextResponse } {
  if (process.env.LABWATCH_DISABLE_RATE_LIMIT === "1") {
    return { allowed: true };
  }

  const store = getRateStore();
  const now = Date.now();

  if (store.size > 5000) {
    for (const [k, v] of store.entries()) {
      if (v.resetAt <= now) store.delete(k);
    }
    while (store.size >= 5000) {
      const oldestKey = store.keys().next().value;
      if (oldestKey === undefined) break;
      store.delete(oldestKey);
    }
  }

  const key = `${bucketName}:${clientKey}`;
  const current = store.get(key);
  if (!current || current.resetAt <= now) {
    store.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true };
  }

  current.count += 1;
  if (current.count > maxRequests) {
    const retryAfter = Math.max(1, Math.ceil((current.resetAt - now) / 1000));
    return {
      allowed: false,
      response: NextResponse.json(
        { error: "Too many requests. Please slow down." },
        {
          status: 429,
          headers: { "Retry-After": String(retryAfter) },
        }
      ),
    };
  }

  return { allowed: true };
}

export async function readJsonWithLimit(
  request: Request,
  maxBytes: number = DEFAULT_ADMIN_MAX_BYTES
): Promise<
  | { ok: true; data: unknown }
  | { ok: false; response: NextResponse }
> {
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const parsedLen = Number(contentLength);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return {
        ok: false,
        response: NextResponse.json(
          { error: `Payload too large (max ${maxBytes} bytes)` },
          { status: 413 }
        ),
      };
    }
  }

  let rawText = "";
  if (request.body) {
    const reader = request.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: false });
    let totalBytes = 0;
    const chunks: string[] = [];

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            return {
              ok: false,
              response: NextResponse.json(
                { error: `Payload too large (max ${maxBytes} bytes)` },
                { status: 413 }
              ),
            };
          }
          chunks.push(decoder.decode(value, { stream: true }));
        }
      }
      chunks.push(decoder.decode());
      rawText = chunks.join("");
    } catch {
      return {
        ok: false,
        response: NextResponse.json({ error: "Failed to read request body" }, { status: 400 }),
      };
    }
  } else {
    try {
      rawText = await request.text();
    } catch {
      return {
        ok: false,
        response: NextResponse.json({ error: "Failed to read request body" }, { status: 400 }),
      };
    }
    if (Buffer.byteLength(rawText, "utf8") > maxBytes) {
      return {
        ok: false,
        response: NextResponse.json(
          { error: `Payload too large (max ${maxBytes} bytes)` },
          { status: 413 }
        ),
      };
    }
  }

  if (!rawText.trim()) {
    return {
      ok: false,
      response: NextResponse.json({ error: "Empty JSON payload" }, { status: 400 }),
    };
  }

  try {
    const parsed: unknown = JSON.parse(rawText);
    return { ok: true, data: parsed };
  } catch {
    return {
      ok: false,
      response: NextResponse.json({ error: "Invalid JSON payload" }, { status: 400 }),
    };
  }
}

export function escapeSqlLike(input: string): string {
  return input.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  if (net.isIPv4(normalized)) {
    const parts = normalized.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n))) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a >= 224) return true; // multicast + reserved
    return false;
  }

  if (net.isIPv6(normalized)) {
    if (normalized === "::" || normalized === "::1") return true;
    if (normalized.startsWith("fe80:") || normalized.startsWith("fe9") || normalized.startsWith("fea") || normalized.startsWith("feb")) {
      return true; // link-local fe80::/10
    }
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) {
      return true; // unique local fc00::/7
    }
    if (normalized.startsWith("ff")) return true; // multicast
    if (normalized.startsWith("::ffff:")) {
      return isPrivateOrReservedIp(normalized.slice(7));
    }
    return false;
  }

  return true;
}

export function validateWebhookUrlStatic(rawUrl: string): { ok: true; url: URL } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Webhook URL must be a valid http:// or https:// URL" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Webhook URL protocol must be http: or https:" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Webhook URL must not include embedded credentials" };
  }

  const allowPrivate = process.env.LABWATCH_ALLOW_PRIVATE_WEBHOOKS === "true";
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) {
    return { ok: false, error: "Webhook URL must contain a valid hostname" };
  }

  if (!allowPrivate) {
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal")
    ) {
      return { ok: false, error: "Private or local webhook hostnames are not permitted" };
    }
    if (net.isIP(host) !== 0 && isPrivateOrReservedIp(host)) {
      return { ok: false, error: "Private, loopback, or link-local IP webhook targets are not permitted" };
    }
  }

  return { ok: true, url: parsed };
}

export async function assertWebhookTargetReachableSafe(rawUrl: string): Promise<URL> {
  const staticCheck = validateWebhookUrlStatic(rawUrl);
  if (!staticCheck.ok) {
    throw new Error(staticCheck.error);
  }
  const allowPrivate = process.env.LABWATCH_ALLOW_PRIVATE_WEBHOOKS === "true";
  if (allowPrivate) {
    return staticCheck.url;
  }

  const host = staticCheck.url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) !== 0) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error("Blocked private or reserved IP webhook target");
    }
    return staticCheck.url;
  }

  const records = await dns.lookup(host, { all: true });
  if (!records || records.length === 0) {
    throw new Error("DNS resolution failed for webhook hostname");
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error("Blocked webhook target resolving to private or reserved IP");
    }
  }
  return staticCheck.url;
}

const HTTP_HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const FORBIDDEN_CUSTOM_HEADERS = new Set([
  "host",
  "content-length",
  "content-type",
  "connection",
  "transfer-encoding",
  "cookie",
  "user-agent",
]);

export function parseSafeSecretHeader(
  raw: string
): { ok: true; header?: [string, string] } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true };
  if (/[\r\n\x00]/.test(trimmed)) {
    return { ok: false, error: "Secret header must not contain CR, LF, or null bytes" };
  }

  const colonIdx = trimmed.indexOf(":");
  if (colonIdx > 0) {
    const name = trimmed.slice(0, colonIdx).trim();
    const val = trimmed.slice(colonIdx + 1).trim();
    if (!HTTP_HEADER_NAME_RE.test(name) || FORBIDDEN_CUSTOM_HEADERS.has(name.toLowerCase())) {
      return { ok: false, error: "Invalid or restricted custom HTTP header name" };
    }
    if (!val || val.length > 512) {
      return { ok: false, error: "Invalid header value length" };
    }
    return { ok: true, header: [name, val] };
  }

  if (trimmed.length > 512) {
    return { ok: false, error: "Authorization token exceeds max length" };
  }
  return {
    ok: true,
    header: ["Authorization", trimmed.startsWith("Bearer ") ? trimmed : `Bearer ${trimmed}`],
  };
}

export function safeApiError(err: unknown, status = 500, publicMessage = "Internal server error"): NextResponse {
  if (status >= 500) {
    const msg = err instanceof Error ? err.message : "Unknown error";
    console.error("[labwatch-api-error]", msg);
  }
  return NextResponse.json({ error: publicMessage }, { status });
}
