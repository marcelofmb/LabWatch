import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  getClientIdentifier,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import { ApiKeyCreateSchema, ApiKeyDeleteSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 20, 60_000);
  if (!rl.allowed) return rl.response;

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = ApiKeyCreateSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid API key payload", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  try {
    const name = parsed.data.name;
    const apiKey = `lw_live_${crypto.randomBytes(24).toString("hex")}`;
    const keyPrefix = apiKey.slice(0, 12);
    const keyHash = crypto.createHash("sha256").update(apiKey).digest("hex");
    const nowIso = new Date().toISOString();

    const db = getDb();
    const info = db
      .prepare(`
        INSERT INTO api_keys (name, key_prefix, key_hash, last_used_at, created_at, revoked)
        VALUES (?, ?, ?, NULL, ?, 0)
      `)
      .run(name, keyPrefix, keyHash, nowIso);

    return NextResponse.json(
      {
        ok: true,
        apiKey,
        record: {
          id: Number(info.lastInsertRowid),
          name,
          key_prefix: keyPrefix,
          last_used_at: null,
          created_at: nowIso,
          revoked: false,
        },
      },
      { status: 201 }
    );
  } catch (err) {
    return safeApiError(err, 500, "Failed to issue collector API key");
  }
}

export async function DELETE(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("admin", getClientIdentifier(request), 20, 60_000);
  if (!rl.allowed) return rl.response;

  const rawBody = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!rawBody.ok) return rawBody.response;

  const parsed = ApiKeyDeleteSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Valid API key id is required", details: parsed.error.issues.slice(0, 5) },
      { status: 400 }
    );
  }

  try {
    const db = getDb();
    const info = db
      .prepare(`UPDATE api_keys SET revoked = 1 WHERE id = ?`)
      .run(parsed.data.id);
    if (info.changes === 0) {
      return NextResponse.json({ error: "API key not found" }, { status: 404 });
    }
    return NextResponse.json({ ok: true });
  } catch (err) {
    return safeApiError(err, 500, "Failed to revoke API key");
  }
}
