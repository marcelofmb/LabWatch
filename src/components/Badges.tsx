"use client";

import type { EventCategory, EventStatus, Severity } from "@/lib/types";

const SEVERITY_STYLES: Record<Severity, string> = {
  Critical: "bg-red-500/15 text-red-400 ring-1 ring-inset ring-red-500/30",
  High: "bg-orange-500/15 text-orange-400 ring-1 ring-inset ring-orange-500/30",
  Medium: "bg-amber-500/15 text-amber-400 ring-1 ring-inset ring-amber-500/30",
  Low: "bg-blue-500/15 text-blue-400 ring-1 ring-inset ring-blue-500/30",
  Healthy: "bg-emerald-500/15 text-emerald-400 ring-1 ring-inset ring-emerald-500/30",
};

const SEVERITY_DOT: Record<Severity, string> = {
  Critical: "bg-red-400",
  High: "bg-orange-400",
  Medium: "bg-amber-400",
  Low: "bg-blue-400",
  Healthy: "bg-emerald-400",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.Medium}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[severity] ?? SEVERITY_DOT.Medium}`} />
      {severity}
    </span>
  );
}

const CATEGORY_STYLES: Record<EventCategory, string> = {
  SSH: "bg-zinc-800 text-zinc-200 ring-1 ring-inset ring-zinc-700",
  UFW: "bg-amber-950/50 text-amber-300 ring-1 ring-inset ring-amber-700/40",
  Docker: "bg-blue-950/50 text-blue-300 ring-1 ring-inset ring-blue-700/40",
  "Port Scan": "bg-red-950/50 text-red-300 ring-1 ring-inset ring-red-700/40",
};

export function CategoryBadge({ category }: { category: EventCategory }) {
  return (
    <span
      className={`inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[11px] font-medium whitespace-nowrap ${CATEGORY_STYLES[category] ?? "bg-zinc-800 text-zinc-300"}`}
    >
      {category}
    </span>
  );
}

const STATUS_STYLES: Record<EventStatus, string> = {
  Open: "bg-red-500/10 text-red-300 ring-1 ring-inset ring-red-500/25",
  Acknowledged: "bg-amber-500/10 text-amber-300 ring-1 ring-inset ring-amber-500/25",
  Resolved: "bg-emerald-500/10 text-emerald-300 ring-1 ring-inset ring-emerald-500/25",
};

export function StatusBadge({ status }: { status: EventStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${STATUS_STYLES[status] ?? STATUS_STYLES.Open}`}
    >
      {status}
    </span>
  );
}

export function ContainerStatusBadge({ status }: { status: string }) {
  const s = status.toLowerCase();
  let cls = "bg-zinc-800 text-zinc-300 ring-1 ring-inset ring-zinc-700";
  let dot = "bg-zinc-400";
  if (s === "running") {
    cls = "bg-emerald-500/15 text-emerald-400 ring-1 ring-inset ring-emerald-500/30";
    dot = "bg-emerald-400";
  } else if (s === "restarting") {
    cls = "bg-orange-500/15 text-orange-400 ring-1 ring-inset ring-orange-500/30";
    dot = "bg-orange-400";
  } else if (s === "dead" || s === "exited") {
    cls = "bg-red-500/15 text-red-400 ring-1 ring-inset ring-red-500/30";
    dot = "bg-red-400";
  } else if (s === "paused") {
    cls = "bg-amber-500/15 text-amber-400 ring-1 ring-inset ring-amber-500/30";
    dot = "bg-amber-400";
  }

  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 font-mono text-[11px] font-medium whitespace-nowrap ${cls}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      {s}
    </span>
  );
}
