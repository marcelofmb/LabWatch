import { NextResponse } from "next/server";
import { getSetting, setSetting } from "@/lib/db";
import { runSimulatorTick } from "@/lib/simulator";

export const dynamic = "force-dynamic";

export async function GET() {
  const enabled = getSetting("simulator_enabled", "false") === "true";
  return NextResponse.json({ enabled });
}

export async function POST(request: Request) {
  let body: { enabled?: boolean; tick?: boolean } = {};
  try {
    body = (await request.json()) as { enabled?: boolean; tick?: boolean };
  } catch {
    body = {};
  }

  let enabled = getSetting("simulator_enabled", "false") === "true";
  if (typeof body.enabled === "boolean") {
    enabled = body.enabled;
    setSetting("simulator_enabled", enabled ? "true" : "false");
  }

  if (body.tick) {
    const result = runSimulatorTick();
    return NextResponse.json({ enabled, ticked: true, result });
  }

  return NextResponse.json({ enabled, ticked: false });
}
