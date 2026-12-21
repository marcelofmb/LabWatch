"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  ArrowUpRight,
  ChevronDown,
  ChevronRight,
  Container,
  Flame,
  Radar,
  Search,
  Server,
  Terminal,
} from "lucide-react";
import type {
  EventCategory,
  EventStatus,
  HostRecord,
  HourlyTrafficPoint,
  SecurityEventRecord,
  Severity,
} from "@/lib/types";
import { formatRelativeTime, formatTimestamp } from "@/lib/format";
import { useSimulator } from "./SimulatorContext";
import { CategoryBadge, SeverityBadge } from "./Badges";
import { ThreatActivityChart } from "./ThreatActivityChart";
import { ExportMenu } from "./ExportMenu";

interface OverviewResponse {
  kpis: {
    failedSsh24h: number;
    ufwBlocked24h: number;
    unhealthyContainers: number;
    unexpectedPorts: number;
  };
  hosts: HostRecord[];
  timeseries: HourlyTrafficPoint[];
  events: SecurityEventRecord[];
}

const CATEGORIES: Array<"All" | EventCategory> = [
  "All",
  "SSH",
  "UFW",
  "Docker",
  "Port Scan",
];
const SEVERITIES: Array<"All" | Severity> = [
  "All",
  "Critical",
  "High",
  "Medium",
  "Low",
  "Healthy",
];
const STATUSES: Array<"All" | EventStatus> = [
  "All",
  "Open",
  "Acknowledged",
  "Resolved",
];

export function OverviewClient() {
  const { tickCount } = useSimulator();
  const searchParams = useSearchParams();
  const paramHost = searchParams.get("host");
  const paramSearch = searchParams.get("search");
  const queryKey = `${paramHost ?? ""}|${paramSearch ?? ""}`;

  const [data, setData] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [category, setCategory] = useState<"All" | EventCategory>("All");
  const [severity, setSeverity] = useState<"All" | Severity>("All");
  const [statusFilter, setStatusFilter] = useState<"All" | EventStatus>("All");
  const [hostFilter, setHostFilter] = useState(paramHost || "All");
  const [search, setSearch] = useState(paramSearch || "");
  const [appliedKey, setAppliedKey] = useState(queryKey);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [updatingId, setUpdatingId] = useState<number | null>(null);

  if (appliedKey !== queryKey) {
    setAppliedKey(queryKey);
    if (paramHost) setHostFilter(paramHost);
    if (paramSearch !== null) setSearch(paramSearch);
  }

  const fetchData = useCallback(async () => {
    const params = new URLSearchParams();
    if (category !== "All") params.set("category", category);
    if (severity !== "All") params.set("severity", severity);
    if (statusFilter !== "All") params.set("status", statusFilter);
    if (hostFilter !== "All") params.set("host", hostFilter);
    if (search.trim()) params.set("search", search.trim());
    params.set("limit", "60");

    try {
      const res = await fetch(`/api/overview?${params.toString()}`, {
        cache: "no-store",
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as OverviewResponse;
      setData(json);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load overview");
    }
  }, [category, severity, statusFilter, hostFilter, search]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fetchData();
    }, search ? 180 : 0);
    return () => window.clearTimeout(timer);
  }, [fetchData, tickCount, search]);

  const handleStatusChange = async (eventId: number, nextStatus: EventStatus) => {
    setUpdatingId(eventId);
    setData((prev) =>
      prev
        ? {
            ...prev,
            events: prev.events.map((ev) =>
              ev.id === eventId ? { ...ev, status: nextStatus } : ev
            ),
          }
        : prev
    );
    try {
      const res = await fetch(`/api/events/${eventId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: nextStatus }),
      });
      if (!res.ok) {
        await fetchData();
      }
    } finally {
      setUpdatingId(null);
    }
  };

  const kpis = data?.kpis ?? {
    failedSsh24h: 0,
    ufwBlocked24h: 0,
    unhealthyContainers: 0,
    unexpectedPorts: 0,
  };

  const kpiCards = [
    {
      id: "kpi-failed-ssh",
      label: "Failed SSH Attempts (24h)",
      value: kpis.failedSsh24h,
      href: "/ssh",
      icon: Terminal,
      tone: kpis.failedSsh24h > 50 ? "text-red-400" : "text-orange-400",
      sub: "auth.log failures & invalid users",
    },
    {
      id: "kpi-ufw-blocked",
      label: "UFW Blocked Connections (24h)",
      value: kpis.ufwBlocked24h,
      href: "/firewall",
      icon: Flame,
      tone: "text-amber-400",
      sub: "Inbound packets dropped by UFW",
    },
    {
      id: "kpi-unhealthy-containers",
      label: "Unhealthy / Restarting Containers",
      value: kpis.unhealthyContainers,
      href: "/infrastructure",
      icon: Container,
      tone: kpis.unhealthyContainers > 0 ? "text-orange-400" : "text-emerald-400",
      sub: kpis.unhealthyContainers > 0 ? "Requires container inspection" : "All containers running",
    },
    {
      id: "kpi-unexpected-ports",
      label: "Unexpected Open Ports",
      value: kpis.unexpectedPorts,
      href: "/infrastructure#ports",
      icon: Radar,
      tone: kpis.unexpectedPorts > 0 ? "text-red-400" : "text-emerald-400",
      sub: kpis.unexpectedPorts > 0 ? "Outside approved port baseline" : "Matches approved baseline",
    },
  ];

  const hosts = data?.hosts ?? [];

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Home Lab Security Overview
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Real-time posture across SSH authentication, UFW firewall drops, Docker workloads, and listening port baselines.
          </p>
        </div>
        {error && (
          <div className="rounded-lg bg-red-500/10 px-3 py-1.5 text-xs text-red-300 ring-1 ring-inset ring-red-500/30">
            Error loading telemetry: {error}
          </div>
        )}
      </header>

      {/* Top KPI Cards */}
      <section aria-label="Key security indicators" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpiCards.map((card) => {
          const Icon = card.icon;
          return (
            <Link
              key={card.id}
              id={card.id}
              href={card.href}
              className="panel-surface panel-surface-hover group rounded-xl p-5 flex flex-col justify-between gap-4"
            >
              <div className="flex items-start justify-between gap-2">
                <span className="text-xs font-medium text-zinc-400">{card.label}</span>
                <Icon className={`h-4 w-4 shrink-0 ${card.tone}`} />
              </div>
              <div className="flex items-end justify-between gap-2">
                <div>
                  <div className={`text-3xl font-semibold tracking-tight tabular-nums ${card.tone}`}>
                    {data ? card.value.toLocaleString() : "—"}
                  </div>
                  <div className="mt-1 text-[11px] text-zinc-500">{card.sub}</div>
                </div>
                <ArrowUpRight className="h-4 w-4 text-zinc-600 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-zinc-300" />
              </div>
            </Link>
          );
        })}
      </section>

      {/* Chart + Monitored Hosts */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="xl:col-span-2 min-w-0">
          <ThreatActivityChart data={data?.timeseries ?? []} />
        </div>

        <section className="panel-surface rounded-xl p-5 flex flex-col">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Monitored Hosts</h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Active Linux nodes reporting telemetry
              </p>
            </div>
            <Server className="h-4 w-4 text-zinc-500" />
          </div>

          <ul className="divide-y divide-zinc-800/70 flex-1 overflow-y-auto">
            {hosts.map((host) => {
              const badgeCls =
                host.status === "online"
                  ? "bg-emerald-500/15 text-emerald-400 ring-emerald-500/30"
                  : host.status === "degraded"
                    ? "bg-orange-500/15 text-orange-400 ring-orange-500/30"
                    : "bg-red-500/15 text-red-400 ring-red-500/30";
              return (
                <li key={host.hostname} className="py-3 first:pt-0 last:pb-0">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate font-mono text-xs font-medium text-zinc-100">
                        {host.hostname}
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-zinc-500">
                        {host.os_info}
                      </div>
                    </div>
                    <span
                      className={`inline-flex shrink-0 items-center rounded-md px-2 py-0.5 font-mono text-[10px] font-medium uppercase ring-1 ring-inset ${badgeCls}`}
                    >
                      {host.status}
                    </span>
                  </div>
                  <div className="mt-1.5 flex items-center justify-between font-mono text-[11px] tabular-nums text-zinc-400">
                    <span>{host.ip_address}</span>
                    <span className="text-zinc-500">
                      {formatRelativeTime(host.last_seen)}
                    </span>
                  </div>
                </li>
              );
            })}
            {hosts.length === 0 && (
              <li className="py-8 text-center text-xs text-zinc-500">
                No hosts registered yet.
              </li>
            )}
          </ul>
        </section>
      </div>

      {/* Live Security Event Feed */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="border-b border-zinc-800/80 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Live Security Event Feed
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Click any row to inspect raw details, or triage status inline.
              </p>
            </div>
            <div className="flex items-center gap-3">
              <span className="font-mono text-xs tabular-nums text-zinc-500">
                {data ? `${data.events.length} events shown` : "Loading..."}
              </span>
              <ExportMenu
                idPrefix="export-overview"
                filename="labwatch-security-events"
                rows={data?.events ?? []}
                columns={[
                  { key: "timestamp", label: "Timestamp" },
                  { key: "hostname", label: "Host" },
                  { key: "source_ip", label: "Source IP" },
                  { key: "category", label: "Category" },
                  { key: "event_type", label: "Event Type" },
                  { key: "summary", label: "Summary" },
                  { key: "severity", label: "Severity" },
                  { key: "status", label: "Status" },
                  { key: "details", label: "Details" },
                ]}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex flex-wrap items-center gap-1 rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800">
              {CATEGORIES.map((cat) => (
                <button
                  key={cat}
                  id={`feed-cat-${cat.toLowerCase().replace(/\s+/g, "-")}`}
                  type="button"
                  onClick={() => setCategory(cat)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    category === cat
                      ? "bg-zinc-700 text-white"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>

            <div className="relative min-w-[200px] flex-1 max-w-xs">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                id="feed-search"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, host, summary..."
                className="w-full rounded-lg bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
              />
            </div>

            <select
              id="feed-severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as "All" | Severity)}
              aria-label="Filter by severity"
              className="rounded-lg bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {s === "All" ? "All Severities" : s}
                </option>
              ))}
            </select>

            <select
              id="feed-status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as "All" | EventStatus)}
              aria-label="Filter by status"
              className="rounded-lg bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s === "All" ? "All Statuses" : s}
                </option>
              ))}
            </select>

            <select
              id="feed-host"
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              aria-label="Filter by host"
              className="rounded-lg bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
            >
              <option value="All">All Hosts</option>
              {hosts.map((h) => (
                <option key={h.hostname} value={h.hostname}>
                  {h.hostname}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="w-8 px-3 py-3" />
                <th className="px-3 py-3 whitespace-nowrap">Timestamp</th>
                <th className="px-3 py-3 whitespace-nowrap">Host</th>
                <th className="px-3 py-3 whitespace-nowrap">Source IP</th>
                <th className="px-3 py-3 whitespace-nowrap">Category</th>
                <th className="px-3 py-3">Summary</th>
                <th className="px-3 py-3 whitespace-nowrap">Severity</th>
                <th className="px-4 py-3 whitespace-nowrap">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {data?.events.map((ev) => {
                const isExpanded = expandedId === ev.id;
                const statusTone =
                  ev.status === "Open"
                    ? "text-red-300 ring-red-500/30 bg-red-500/10"
                    : ev.status === "Acknowledged"
                      ? "text-amber-300 ring-amber-500/30 bg-amber-500/10"
                      : "text-emerald-300 ring-emerald-500/30 bg-emerald-500/10";
                return (
                  <React.Fragment key={ev.id}>
                    <tr
                      onClick={() => setExpandedId(isExpanded ? null : ev.id)}
                      className="cursor-pointer transition-colors hover:bg-zinc-900/60"
                    >
                      <td className="px-3 py-3 text-zinc-500">
                        {isExpanded ? (
                          <ChevronDown className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5" />
                        )}
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] tabular-nums text-zinc-400 whitespace-nowrap">
                        {formatTimestamp(ev.timestamp)}
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] text-zinc-200 whitespace-nowrap">
                        {ev.hostname}
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] tabular-nums text-zinc-300 whitespace-nowrap">
                        {ev.source_ip || "—"}
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <CategoryBadge category={ev.category} />
                      </td>
                      <td className="px-3 py-3 text-zinc-200 max-w-md truncate">
                        {ev.summary}
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <SeverityBadge severity={ev.severity} />
                      </td>
                      <td
                        className="px-4 py-3 whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <select
                          id={`event-status-${ev.id}`}
                          aria-label={`Status for event ${ev.id}`}
                          disabled={updatingId === ev.id}
                          value={ev.status}
                          onChange={(e) =>
                            void handleStatusChange(ev.id, e.target.value as EventStatus)
                          }
                          className={`rounded-md px-2 py-1 text-[11px] font-medium ring-1 ring-inset cursor-pointer focus:outline-none ${statusTone}`}
                        >
                          <option value="Open" className="bg-zinc-950 text-zinc-100">
                            Open
                          </option>
                          <option
                            value="Acknowledged"
                            className="bg-zinc-950 text-zinc-100"
                          >
                            Acknowledged
                          </option>
                          <option value="Resolved" className="bg-zinc-950 text-zinc-100">
                            Resolved
                          </option>
                        </select>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-zinc-950/70">
                        <td colSpan={8} className="px-10 py-3">
                          <div className="grid gap-2 text-xs sm:grid-cols-3">
                            <div>
                              <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                                Event Type
                              </div>
                              <div className="mt-0.5 font-mono text-zinc-300">
                                {ev.event_type || "security_event"}
                              </div>
                            </div>
                            <div className="sm:col-span-2">
                              <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                                Details &amp; Raw Context
                              </div>
                              <div className="mt-0.5 font-mono text-[11px] text-zinc-300 break-all">
                                {ev.details || ev.summary}
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
              {data && data.events.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-6 py-12 text-center text-xs text-zinc-500">
                    No security events match your current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
