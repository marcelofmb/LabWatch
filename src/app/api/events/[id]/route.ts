import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import type { EventStatus, SecurityEventRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

const ALLOWED_STATUSES: EventStatus[] = ["Open", "Acknowledged", "Resolved"];

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const eventId = Number(id);
  if (!Number.isInteger(eventId) || eventId <= 0) {
    return NextResponse.json({ error: "Invalid event ID" }, { status: 400 });
  }

  let body: { status?: string };
  try {
    body = (await request.json()) as { status?: string };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  if (!body.status || !ALLOWED_STATUSES.includes(body.status as EventStatus)) {
    return NextResponse.json(
      { error: "status must be one of: Open, Acknowledged, Resolved" },
      { status: 400 }
    );
  }

  const db = getDb();
  const info = db
    .prepare(`UPDATE security_events SET status = ? WHERE id = ?`)
    .run(body.status, eventId);

  if (info.changes === 0) {
    return NextResponse.json({ error: "Event not found" }, { status: 404 });
  }

  const updated = db
    .prepare(`SELECT * FROM security_events WHERE id = ?`)
    .get(eventId) as SecurityEventRecord;

  return NextResponse.json({ ok: true, event: updated });
}
