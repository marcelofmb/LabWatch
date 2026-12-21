import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";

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
  let body: {
    hostname?: string;
    port?: number;
    protocol?: string;
    process_name?: string;
    notes?: string;
  };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const hostname = (body.hostname || "").trim();
  const port = Number(body.port);
  const protocol = (body.protocol || "tcp").trim().toLowerCase();
  const processName = (body.process_name || "").trim();
  const notes = (body.notes || "Approved via LabWatch UI").trim();

  if (!hostname || !Number.isInteger(port) || port <= 0 || port > 65535) {
    return NextResponse.json(
      { error: "Valid hostname and port (1-65535) are required" },
      { status: 400 }
    );
  }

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

    // Resolve matching open unexpected_port alerts
    db.prepare(
      `UPDATE security_events
       SET status = 'Resolved'
       WHERE hostname = ?
         AND event_type = 'unexpected_port'
         AND status != 'Resolved'
         AND summary LIKE ?`
    ).run(hostname, `%port ${port}/${protocol}%`);

    refreshHostStatus(hostname);
  })();

  const baseline = db
    .prepare(
      `SELECT * FROM port_baselines WHERE hostname = ? AND port = ? AND protocol = ?`
    )
    .get(hostname, port, protocol);

  return NextResponse.json({ ok: true, baseline });
}

export async function DELETE(request: Request) {
  let body: {
    id?: number;
    hostname?: string;
    port?: number;
    protocol?: string;
  };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const db = getDb();
  let affectedHost = (body.hostname || "").trim();

  if (body.id && Number.isInteger(Number(body.id))) {
    const existing = db
      .prepare(`SELECT id, hostname FROM port_baselines WHERE id = ?`)
      .get(Number(body.id)) as { id: number; hostname: string } | undefined;
    if (!existing) {
      return NextResponse.json({ error: "Baseline entry not found" }, { status: 404 });
    }
    affectedHost = existing.hostname;
    db.prepare(`DELETE FROM port_baselines WHERE id = ?`).run(existing.id);
  } else if (affectedHost && body.port && body.protocol) {
    const info = db
      .prepare(
        `DELETE FROM port_baselines WHERE hostname = ? AND port = ? AND LOWER(protocol) = LOWER(?)`
      )
      .run(affectedHost, Number(body.port), String(body.protocol));
    if (info.changes === 0) {
      return NextResponse.json({ error: "Baseline entry not found" }, { status: 404 });
    }
  } else {
    return NextResponse.json(
      { error: "Provide id or (hostname, port, protocol)" },
      { status: 400 }
    );
  }

  if (affectedHost) {
    refreshHostStatus(affectedHost);
  }

  return NextResponse.json({ ok: true });
}
