import { NextResponse } from "next/server";
import { requireApiAuth } from "@/lib/auth";
import { getDb } from "@/lib/db";
import {
  checkRateLimit,
  DEFAULT_ADMIN_MAX_BYTES,
  escapeSqlLike,
  getClientIdentifier,
  readJsonWithLimit,
  safeApiError,
} from "@/lib/http-security";
import { PortBaselineCreateSchema, PortBaselineDeleteSchema } from "@/lib/validation";

export const dynamic = "force-dynamic";

function refreshHostStatus(hostname: string) {
  const db = getDb();
  const unhealthy = (
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM docker_containers
         WHERE hostname = ? AND status IN ('restarting', 'exited', 'dead')`
      )
      .get(hostname) as { cnt: number }
  ).cnt;

  const unexpected = (
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM listening_ports lp
         LEFT JOIN port_baselines pb
           ON pb.hostname = lp.hostname AND pb.port = lp.port AND LOWER(pb.protocol) = LOWER(lp.protocol)
         WHERE lp.hostname = ? AND pb.id IS NULL`
      )
      .get(hostname) as { cnt: number }
  ).cnt;

  db.prepare(`UPDATE hosts SET status = ? WHERE hostname = ?`).run(
    unhealthy > 0 || unexpected > 0 ? "degraded" : "online",
    hostname
  );
}

export async function POST(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("mutate", getClientIdentifier(request), 120, 60_000);
  if (!rl.allowed) return rl.response;

  const parsed = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!parsed.ok) return parsed.response;

  const validated = PortBaselineCreateSchema.safeParse(parsed.data);
  if (!validated.success) {
    return NextResponse.json(
      { error: "Valid hostname, port (1-65535), and protocol are required" },
      { status: 400 }
    );
  }

  const { hostname, port, process_name: processName, notes } = validated.data;
  const protocol = validated.data.protocol.toLowerCase();

  try {
    const db = getDb();
    const nowIso = new Date().toISOString();

    db.transaction(() => {
      db.prepare(
        `INSERT INTO port_baselines (hostname, port, protocol, process_name, notes, approved_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(hostname, port, protocol) DO UPDATE SET
           process_name = excluded.process_name,
           notes = excluded.notes,
           approved_at = excluded.approved_at`
      ).run(hostname, port, protocol, processName, notes, nowIso);

      db.prepare(
        `UPDATE security_events
         SET status = 'Resolved'
         WHERE hostname = ?
           AND event_type = 'unexpected_port'
           AND status != 'Resolved'
           AND summary LIKE ? ESCAPE '\\'`
      ).run(hostname, `%${escapeSqlLike(`port ${port}/${protocol}`)}%`);

      refreshHostStatus(hostname);
    })();

    const baseline = db
      .prepare(
        `SELECT * FROM port_baselines WHERE hostname = ? AND port = ? AND protocol = ?`
      )
      .get(hostname, port, protocol);

    return NextResponse.json({ ok: true, baseline });
  } catch (err) {
    return safeApiError(err);
  }
}

export async function DELETE(request: Request) {
  const auth = requireApiAuth(request);
  if (!auth.ok) return auth.response;

  const rl = checkRateLimit("mutate", getClientIdentifier(request), 120, 60_000);
  if (!rl.allowed) return rl.response;

  const parsed = await readJsonWithLimit(request, DEFAULT_ADMIN_MAX_BYTES);
  if (!parsed.ok) return parsed.response;

  const validated = PortBaselineDeleteSchema.safeParse(parsed.data);
  if (!validated.success) {
    return NextResponse.json(
      { error: "Provide valid id or (hostname, port, protocol)" },
      { status: 400 }
    );
  }

  try {
    const db = getDb();
    let affectedHost = "";

    if ("id" in validated.data) {
      const existing = db
        .prepare(`SELECT id, hostname FROM port_baselines WHERE id = ?`)
        .get(validated.data.id) as { id: number; hostname: string } | undefined;
      if (!existing) {
        return NextResponse.json({ error: "Baseline entry not found" }, { status: 404 });
      }
      affectedHost = existing.hostname;
      db.prepare(`DELETE FROM port_baselines WHERE id = ?`).run(existing.id);
    } else {
      affectedHost = validated.data.hostname;
      const info = db
        .prepare(
          `DELETE FROM port_baselines WHERE hostname = ? AND port = ? AND LOWER(protocol) = LOWER(?)`
        )
        .run(affectedHost, validated.data.port, validated.data.protocol);
      if (info.changes === 0) {
        return NextResponse.json({ error: "Baseline entry not found" }, { status: 404 });
      }
    }

    if (affectedHost) {
      refreshHostStatus(affectedHost);
    }

    return NextResponse.json({ ok: true });
  } catch (err) {
    return safeApiError(err);
  }
}
