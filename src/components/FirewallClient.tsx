"use client";

import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  Ban,
  CheckCircle2,
  Flame,
  Network,
  Search,
  ShieldBan,
} from "lucide-react";
import type { UfwEventRecord } from "@/lib/types";
import { getServiceName } from "@/lib/services";
import { formatRelativeTime, formatTimestamp } from "@/lib/format";
import { buildUfwDenyCommand } from "@/lib/network";
import { useSimulator } from "./SimulatorContext";
import { CopyCommandButton } from "./CopyCommandButton";
import { ExportMenu } from "./ExportMenu";

interface FirewallResponse {
  summary: {
    blocked24h: number;
    allowed24h: number;
    uniqueBlockedIps24h: number;
    topTargetedPort: {
      dest_port: number;
      protocol: string;
      count: number;
      service_name: string;
    } | null;
  };
  topTargetedPorts: Array<{
    dest_port: number;
    protocol: string;
    count: number;
    service_name: string;
  }>;
  topBlockedIps: Array<{
    source_ip: string;
    count: number;
    ports: number[];
    last_seen: string;
  }>;
  protocolBreakdown: Array<{
    protocol: string;
    action: string;
    count: number;
  }>;
  events: UfwEventRecord[];
  hosts: string[];
}

export function FirewallClient() {
  const { tickCount } = useSimulator();
  const searchParams = useSearchParams();
  const paramHost = searchParams.get("host");
  const paramSearch = searchParams.get("search");
  const queryKey = `${paramHost ?? ""}|${paramSearch ?? ""}`;

  const [data, setData] = useState<FirewallResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionFilter, setActionFilter] = useState<"All" | "BLOCK" | "ALLOW">("All");
  const [protocolFilter, setProtocolFilter] = useState<"All" | "TCP" | "UDP">("All");
  const [hostFilter, setHostFilter] = useState(paramHost || "All");
  const [search, setSearch] = useState(paramSearch || "");
  const [appliedKey, setAppliedKey] = useState(queryKey);

  if (appliedKey !== queryKey) {
    setAppliedKey(queryKey);
    if (paramHost) setHostFilter(paramHost);
    if (paramSearch !== null) setSearch(paramSearch);
  }

  const fetchData = useCallback(async () => {
    const params = new URLSearchParams();
    if (actionFilter !== "All") params.set("action", actionFilter);
    if (protocolFilter !== "All") params.set("protocol", protocolFilter);
    if (hostFilter !== "All") params.set("host", hostFilter);
    if (search.trim()) params.set("search", search.trim());
    params.set("limit", "150");

    try {
      const res = await fetch(`/api/firewall?${params.toString()}`, {
        cache: "no-store",
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as FirewallResponse;
      setData(json);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load UFW logs");
    }
  }, [actionFilter, protocolFilter, hostFilter, search]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fetchData();
    }, search ? 180 : 0);
    return () => window.clearTimeout(timer);
  }, [fetchData, tickCount, search]);

  const summary = data?.summary ?? {
    blocked24h: 0,
    allowed24h: 0,
    uniqueBlockedIps24h: 0,
    topTargetedPort: null,
  };

  const maxPortCount = Math.max(
    1,
    ...(data?.topTargetedPorts.map((p) => p.count) ?? [1])
  );

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            UFW Firewall Monitor
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Breakdown of <code className="font-mono text-zinc-300">UFW BLOCK</code> and{" "}
            <code className="font-mono text-zinc-300">UFW ALLOW</code> events parsed from{" "}
            <code className="font-mono text-zinc-300">/var/log/ufw.log</code>.
          </p>
        </div>
        {error && (
          <div className="rounded-lg bg-red-500/10 px-3 py-1.5 text-xs text-red-300 ring-1 ring-inset ring-red-500/30">
            {error}
          </div>
        )}
      </header>

      {/* Top Stat Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">UFW Blocked (24h)</span>
            <Ban className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-amber-400">
            {data ? summary.blocked24h.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Dropped inbound connections</div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">UFW Allowed (24h)</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-emerald-400">
            {data ? summary.allowed24h.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Permitted LAN &amp; VPN traffic</div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Unique Blocked IPs</span>
            <ShieldBan className="h-4 w-4 text-orange-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-orange-400">
            {data ? summary.uniqueBlockedIps24h.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Distinct external sources dropped</div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Most Targeted Port</span>
            <Flame className="h-4 w-4 text-red-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-red-400 font-mono">
            {summary.topTargetedPort ? `:${summary.topTargetedPort.dest_port}` : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            {summary.topTargetedPort
              ? `${summary.topTargetedPort.service_name} (${summary.topTargetedPort.protocol}) · ${summary.topTargetedPort.count} drops`
              : "No blocked port probes yet"}
          </div>
        </div>
      </section>

      {/* Summary Cards: Top Targeted Ports + Top Blocked IPs */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <section className="panel-surface rounded-xl p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Top Targeted Ports
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Destination ports with the highest dropped probe count (24h)
              </p>
            </div>
            <Network className="h-4 w-4 text-zinc-500" />
          </div>

          <ul className="space-y-3">
            {data?.topTargetedPorts.map((p) => {
              const pct = Math.max(5, Math.round((p.count / maxPortCount) * 100));
              return (
                <li key={`${p.dest_port}-${p.protocol}`}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-medium tabular-nums text-zinc-100">
                        {p.dest_port}/{p.protocol}
                      </span>
                      <span className="text-zinc-400">{p.service_name}</span>
                    </div>
                    <span className="font-mono tabular-nums text-amber-300">
                      {p.count}
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-zinc-900">
                    <div
                      className="h-full rounded-full bg-amber-500/80 transition-all duration-300"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </li>
              );
            })}
            {data && data.topTargetedPorts.length === 0 && (
              <li className="py-6 text-center text-xs text-zinc-500">
                No blocked port activity recorded yet.
              </li>
            )}
          </ul>
        </section>

        <section className="panel-surface rounded-xl overflow-hidden flex flex-col">
          <div className="border-b border-zinc-800/80 px-5 py-4">
            <h2 className="text-sm font-semibold text-zinc-100">Top Blocked IPs</h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Repeat scanners dropped across monitored interfaces
            </p>
          </div>
          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-5 py-2.5">Source IP</th>
                  <th className="px-3 py-2.5">Drops</th>
                  <th className="px-3 py-2.5">Ports</th>
                  <th className="px-5 py-2.5 text-right">Rule</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {data?.topBlockedIps.map((item) => (
                  <tr key={item.source_ip} className="hover:bg-zinc-900/50">
                    <td className="px-5 py-2.5">
                      <div className="font-mono text-xs tabular-nums text-amber-300">
                        {item.source_ip}
                      </div>
                      <div className="font-mono text-[10px] text-zinc-500">
                        {formatRelativeTime(item.last_seen)}
                      </div>
                    </td>
                    <td className="px-3 py-2.5 font-mono font-semibold tabular-nums text-zinc-100">
                      {item.count}
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex flex-wrap gap-1 max-w-[190px]">
                        {item.ports.slice(0, 5).map((pt) => (
                          <span
                            key={pt}
                            className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-zinc-300"
                          >
                            {pt}
                          </span>
                        ))}
                        {item.ports.length > 5 && (
                          <span className="text-[10px] text-zinc-500">
                            +{item.ports.length - 5}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-5 py-2.5 text-right whitespace-nowrap">
                      {(() => {
                        const cmd = buildUfwDenyCommand(item.source_ip, true);
                        return cmd ? (
                          <CopyCommandButton
                            command={cmd}
                            label="UFW Deny"
                            variant="danger"
                          />
                        ) : (
                          <span className="text-zinc-600">—</span>
                        );
                      })()}
                    </td>
                  </tr>
                ))}
                {data && data.topBlockedIps.length === 0 && (
                  <tr>
                    <td colSpan={4} className="px-5 py-8 text-center text-xs text-zinc-500">
                      No blocked source IPs yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* UFW Events Table */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="border-b border-zinc-800/80 p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-100">
              UFW Connection Log
            </h2>
            <div className="flex items-center gap-3">
              <span className="font-mono text-xs tabular-nums text-zinc-500">
                {data ? `${data.events.length} events` : "Loading..."}
              </span>
              <ExportMenu
                idPrefix="export-ufw"
                filename="labwatch-ufw-events"
                rows={data?.events ?? []}
                columns={[
                  { key: "timestamp", label: "Timestamp" },
                  { key: "hostname", label: "Host" },
                  { key: "action", label: "Action" },
                  { key: "source_ip", label: "Source IP" },
                  { key: "dest_ip", label: "Dest IP" },
                  { key: "dest_port", label: "Dest Port" },
                  { key: "protocol", label: "Protocol" },
                  { key: "interface_in", label: "Interface In" },
                  { key: "raw_log", label: "Raw Log" },
                ]}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1 rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800">
              {(["All", "BLOCK", "ALLOW"] as const).map((a) => (
                <button
                  key={a}
                  id={`ufw-action-${a.toLowerCase()}`}
                  type="button"
                  onClick={() => setActionFilter(a)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    actionFilter === a
                      ? "bg-zinc-700 text-white"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {a === "All" ? "All Actions" : `UFW ${a}`}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-1 rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800">
              {(["All", "TCP", "UDP"] as const).map((proto) => (
                <button
                  key={proto}
                  id={`ufw-proto-${proto.toLowerCase()}`}
                  type="button"
                  onClick={() => setProtocolFilter(proto)}
                  className={`rounded-md px-2.5 py-1 font-mono text-xs font-medium transition-colors cursor-pointer ${
                    protocolFilter === proto
                      ? "bg-zinc-700 text-white"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>

            <div className="relative min-w-[200px] flex-1 max-w-xs">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                id="ufw-search"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search IP, port, interface..."
                className="w-full rounded-lg bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
              />
            </div>

            <select
              id="ufw-host"
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              aria-label="Filter UFW events by host"
              className="rounded-lg bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
            >
              <option value="All">All Hosts</option>
              {data?.hosts.map((h) => (
                <option key={h} value={h}>
                  {h}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-4 py-2.5 whitespace-nowrap">Timestamp</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Host</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Action</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Source IP</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Dest Port</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Protocol</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Interface</th>
                <th className="px-4 py-2.5 text-right whitespace-nowrap">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {data?.events.map((ev) => (
                <tr key={ev.id} className="hover:bg-zinc-900/50">
                  <td className="px-4 py-2.5 font-mono text-[11px] tabular-nums text-zinc-400 whitespace-nowrap">
                    {formatTimestamp(ev.timestamp)}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-200 whitespace-nowrap">
                    {ev.hostname}
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <span
                      className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-[11px] font-medium ring-1 ring-inset ${
                        ev.action === "BLOCK"
                          ? "bg-red-500/15 text-red-400 ring-red-500/30"
                          : "bg-emerald-500/15 text-emerald-400 ring-emerald-500/30"
                      }`}
                    >
                      UFW {ev.action}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] tabular-nums text-zinc-200 whitespace-nowrap">
                    {ev.source_ip}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] tabular-nums whitespace-nowrap">
                    <span className="text-zinc-100 font-medium">{ev.dest_port}</span>
                    <span className="ml-1.5 font-sans text-zinc-500">
                      {getServiceName(ev.dest_port)}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-300 whitespace-nowrap">
                    {ev.protocol}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-400 whitespace-nowrap">
                    {ev.interface_in || ev.interface_out || "—"}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    {(() => {
                      const cmd =
                        ev.action === "BLOCK"
                          ? buildUfwDenyCommand(ev.source_ip, true)
                          : null;
                      return cmd ? (
                        <CopyCommandButton
                          command={cmd}
                          label="Deny IP"
                          variant="subtle"
                        />
                      ) : (
                        <span className="text-zinc-600">—</span>
                      );
                    })()}
                  </td>
                </tr>
              ))}
              {data && data.events.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-6 py-10 text-center text-xs text-zinc-500">
                    No UFW firewall events match your filters.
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
