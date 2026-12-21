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
import { EventStatusPatchSchema } from "@/lib/validation";
import type { SecurityEventRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("mutate", getClientIdentifier(request), 120, 60_000);
  if (!rl.allowed) return rl.response;

  const { id } = await context.params;
  const eventId = Number(id);
  if (!Number.isInteger(eventId) || eventId <= 0) {
    return NextResponse.json({ error: "Invalid event ID" }, { status: 400 });
  }

  const parsed = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!parsed.ok) return parsed.response;

  const validated = EventStatusPatchSchema.safeParse(parsed.data);
  if (!validated.success) {
    return NextResponse.json(
      { error: "status must be one of: Open, Acknowledged, Resolved" },
      { status: 400 }
    );
  }

  try {
    const db = getDb();
    const info = db
      .prepare(`UPDATE security_events SET status = ? WHERE id = ?`)
      .run(validated.data.status, eventId);

    if (info.changes === 0) {
      return NextResponse.json({ error: "Event not found" }, { status: 404 });
    }

    const updated = db
      .prepare(`SELECT * FROM security_events WHERE id = ?`)
      .get(eventId) as SecurityEventRecord;

    return NextResponse.json({ ok: true, event: updated });
  } catch (err) {
    return safeApiError(err);
  }
}
