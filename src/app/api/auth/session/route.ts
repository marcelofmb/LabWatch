import { NextResponse } from "next/server";
import {
  constantTimeEqualSecret,
  createSessionToken,
  getMasterApiKey,
  isSameOriginForCookieMutation,
  parseCookieValue,
  SESSION_COOKIE_NAME,
  verifySessionToken,
} from "@/lib/auth";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  getClientIdentifier,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import { AuthSessionPostSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

function isHttpsRequest(request: Request): boolean {
  const trustProxy = process.env.LABWATCH_TRUST_PROXY === "true";
  return (
    (trustProxy && request.headers.get("x-forwarded-proto") === "https") ||
    request.url.startsWith("https://")
  );
}

export async function GET(request: Request) {
  const masterKey = getMasterApiKey();
  if (!masterKey) {
    return NextResponse.json({ authenticated: false, configured: false });
  }
  const token = parseCookieValue(request.headers.get("cookie"), SESSION_COOKIE_NAME);
  const authenticated = Boolean(token && verifySessionToken(token, masterKey));
  return NextResponse.json({ authenticated, configured: true });
}

export async function POST(request: Request) {
  const clientIp = getClientIdentifier(request);
  const rl = checkRateLimit("auth-session", clientIp, 15, 60_000);
  if (!rl.allowed) return rl.response;

  if (!isSameOriginForCookieMutation(request)) {
    return NextResponse.json(
      { error: "Forbidden: cross-origin mutation rejected" },
      { status: 403 }
    );
  }

  const masterKey = getMasterApiKey();
  if (!masterKey) {
    return NextResponse.json(
      { error: "Server LABWATCH_API_KEY is not configured; authentication fails closed." },
      { status: 401 }
    );
  }

  const parsedBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!parsedBody.ok) return parsedBody.response;

  const validated = AuthSessionPostSchema.safeParse(parsedBody.data);
  if (!validated.success) {
    return NextResponse.json({ error: "API key is required" }, { status: 400 });
  }

  if (!constantTimeEqualSecret(validated.data.apiKey, masterKey)) {
    return NextResponse.json({ error: "Invalid API key" }, { status: 401 });
  }

  try {
    const token = createSessionToken(masterKey);
    const res = NextResponse.json({ ok: true, authenticated: true });
    res.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: "strict",
      secure: isHttpsRequest(request),
      path: "/",
      maxAge: 8 * 60 * 60,
    });
    return res;
  } catch (err) {
    return safeApiError(err);
  }
}

export async function DELETE(request: Request) {
  const clientIp = getClientIdentifier(request);
  const rl = checkRateLimit("auth-session", clientIp, 30, 60_000);
  if (!rl.allowed) return rl.response;

  if (!isSameOriginForCookieMutation(request)) {
    return NextResponse.json(
      { error: "Forbidden: cross-origin mutation rejected" },
      { status: 403 }
    );
  }

  const res = NextResponse.json({ ok: true, authenticated: false });
  res.cookies.set(SESSION_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "strict",
    secure: isHttpsRequest(request),
    path: "/",
    maxAge: 0,
  });
  return res;
}
