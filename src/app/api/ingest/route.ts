import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { ingestPayload } from "@/lib/ingest";
import type { IngestPayload } from "@/lib/types";

export const dynamic = "force-dynamic";

function isValidApiKey(provided: string | null, expected: string): boolean {
  if (!provided) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export async function POST(request: Request) {
  const configuredKey = (process.env.LABWATCH_API_KEY || "").trim();
  if (configuredKey.length > 0) {
    const provided = request.headers.get("x-api-key");
    if (!isValidApiKey(provided, configuredKey)) {
      return NextResponse.json(
        { error: "Unauthorized: invalid or missing X-API-Key header" },
        { status: 401 }
      );
    }
  }

  let body: IngestPayload;
  try {
    body = (await request.json()) as IngestPayload;
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON payload" },
      { status: 400 }
    );
  }

  if (!body || typeof body !== "object" || typeof body.hostname !== "string" || !body.hostname.trim()) {
    return NextResponse.json(
      { error: "Missing required field: hostname" },
      { status: 400 }
    );
  }

  const hasAnyBatch =
    Array.isArray(body.ssh) ||
    Array.isArray(body.ufw) ||
    Array.isArray(body.docker) ||
    Array.isArray(body.ports) ||
    (body.type && Array.isArray(body.events));

  if (!hasAnyBatch) {
    return NextResponse.json(
      { error: "Payload must include at least one of: ssh, ufw, docker, ports, or (type + events)" },
      { status: 400 }
    );
  }

  try {
    const result = ingestPayload(body);
    return NextResponse.json(result, { status: 200 });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to ingest telemetry";
    return NextResponse.json({ error: message }, { status: 400 });
  }
}
