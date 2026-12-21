"use client";

import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  AlertTriangle,
  Check,
  Container,
  Globe,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type {
  DockerContainerRecord,
  HostRecord,
  ListeningPortRecord,
} from "@/lib/types";
import { isExposedAllInterfaces } from "@/lib/services";
import { formatRelativeTime, formatUptime } from "@/lib/format";
import { useSimulator } from "./SimulatorContext";
import { ContainerStatusBadge } from "./Badges";
import { ExportMenu } from "./ExportMenu";

interface InfrastructureResponse {
  summary: {
    totalContainers: number;
    runningContainers: number;
    unhealthyContainers: number;
    riskyContainers: number;
    totalPorts: number;
    unexpectedPorts: number;
  };
  containers: DockerContainerRecord[];
  ports: ListeningPortRecord[];
  hosts: HostRecord[];
}

export function InfrastructureClient() {
  const { tickCount, triggerRefresh } = useSimulator();
  const searchParams = useSearchParams();
  const paramHost = searchParams.get("host");
  const queryKey = paramHost ?? "";

  const [data, setData] = useState<InfrastructureResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hostFilter, setHostFilter] = useState(paramHost || "All");
  const [appliedKey, setAppliedKey] = useState(queryKey);
  const [containerFilter, setContainerFilter] = useState<
    "all" | "unhealthy" | "privileged" | "exposed"
  >("all");
  const [portFilter, setPortFilter] = useState<"all" | "unexpected" | "expected">("all");
  const [busyPortKey, setBusyPortKey] = useState<string | null>(null);

  if (appliedKey !== queryKey) {
    setAppliedKey(queryKey);
    if (paramHost) setHostFilter(paramHost);
  }

  const fetchData = useCallback(async () => {
    const params = new URLSearchParams();
    if (hostFilter !== "All") params.set("host", hostFilter);
    try {
      const res = await fetch(`/api/infrastructure?${params.toString()}`, {
        cache: "no-store",
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as InfrastructureResponse;
      setData(json);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load infrastructure telemetry");
    }
  }, [hostFilter]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fetchData();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [fetchData, tickCount]);

  const handleApproveBaseline = async (port: ListeningPortRecord) => {
    const key = `${port.hostname}:${port.port}:${port.protocol}`;
    setBusyPortKey(key);
    try {
      const res = await fetch("/api/ports/baseline", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          hostname: port.hostname,
          port: port.port,
          protocol: port.protocol,
          process_name: port.process_name,
          notes: `Approved ${port.service_name} (${port.process_name}) via dashboard`,
        }),
      });
      if (res.ok) {
        await fetchData();
        triggerRefresh();
      }
    } finally {
      setBusyPortKey(null);
    }
  };

  const handleRevokeBaseline = async (port: ListeningPortRecord) => {
    const key = `${port.hostname}:${port.port}:${port.protocol}`;
    setBusyPortKey(key);
    try {
      const res = await fetch("/api/ports/baseline", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          port.baseline_id
            ? { id: port.baseline_id }
            : { hostname: port.hostname, port: port.port, protocol: port.protocol }
        ),
      });
      if (res.ok) {
        await fetchData();
        triggerRefresh();
      }
    } finally {
      setBusyPortKey(null);
    }
  };

  const summary = data?.summary ?? {
    totalContainers: 0,
    runningContainers: 0,
    unhealthyContainers: 0,
    riskyContainers: 0,
    totalPorts: 0,
    unexpectedPorts: 0,
  };

  const filteredContainers = (data?.containers ?? []).filter((c) => {
    if (containerFilter === "unhealthy") {
      return ["restarting", "exited", "dead"].includes(c.status);
    }
    if (containerFilter === "privileged") {
      return c.privileged;
    }
    if (containerFilter === "exposed") {
      return c.exposed_all_interfaces;
    }
    return true;
  });

  const filteredPorts = (data?.ports ?? []).filter((p) => {
    if (portFilter === "unexpected") return !p.expected;
    if (portFilter === "expected") return p.expected;
    return true;
  });

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Docker &amp; Open Ports Monitor
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Container runtime posture, privileged/wildcard interface audits, and{" "}
            <code className="font-mono text-zinc-300">ss -tulnp</code> listening port drift detection.
          </p>
        </div>
        {error && (
          <div className="rounded-lg bg-red-500/10 px-3 py-1.5 text-xs text-red-300 ring-1 ring-inset ring-red-500/30">
            {error}
          </div>
        )}
      </header>

      {/* Summary KPIs */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Running Containers</span>
            <Container className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-zinc-100">
            {data ? `${summary.runningContainers} / ${summary.totalContainers}` : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Across monitored Docker hosts</div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Unhealthy / Restarting</span>
            <AlertTriangle
              className={`h-4 w-4 ${summary.unhealthyContainers > 0 ? "text-orange-400" : "text-emerald-400"}`}
            />
          </div>
          <div
            className={`mt-3 text-3xl font-semibold tabular-nums ${summary.unhealthyContainers > 0 ? "text-orange-400" : "text-emerald-400"}`}
          >
            {data ? summary.unhealthyContainers : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Restarting, exited, or dead</div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Privileged / 0.0.0.0</span>
            <ShieldAlert
              className={`h-4 w-4 ${summary.riskyContainers > 0 ? "text-amber-400" : "text-emerald-400"}`}
            />
          </div>
          <div
            className={`mt-3 text-3xl font-semibold tabular-nums ${summary.riskyContainers > 0 ? "text-amber-400" : "text-emerald-400"}`}
          >
            {data ? summary.riskyContainers : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Elevated risk exposure flags</div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Unexpected Open Ports</span>
            <Radar
              className={`h-4 w-4 ${summary.unexpectedPorts > 0 ? "text-red-400" : "text-emerald-400"}`}
            />
          </div>
          <div
            className={`mt-3 text-3xl font-semibold tabular-nums ${summary.unexpectedPorts > 0 ? "text-red-400" : "text-emerald-400"}`}
          >
            {data ? summary.unexpectedPorts : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            Out of {summary.totalPorts} listening sockets
          </div>
        </div>
      </section>

      {/* Shared Host Filter */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-zinc-500 mr-1">Host:</span>
        <button
          id="infra-host-all"
          type="button"
          onClick={() => setHostFilter("All")}
          className={`rounded-lg px-3 py-1 text-xs font-medium transition-colors cursor-pointer ${
            hostFilter === "All"
              ? "bg-zinc-700 text-white"
              : "bg-zinc-900 text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:text-zinc-200"
          }`}
        >
          All Hosts
        </button>
        {data?.hosts.map((h) => (
          <button
            key={h.hostname}
            id={`infra-host-${h.hostname}`}
            type="button"
            onClick={() => setHostFilter(h.hostname)}
            className={`rounded-lg px-3 py-1 font-mono text-xs font-medium transition-colors cursor-pointer ${
              hostFilter === h.hostname
                ? "bg-zinc-700 text-white"
                : "bg-zinc-900 text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:text-zinc-200"
            }`}
          >
            {h.hostname}
          </button>
        ))}
      </div>

      {/* Docker Containers Table */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="border-b border-zinc-800/80 p-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">Docker Containers</h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Highlights containers running as <code className="font-mono text-red-300">privileged</code> or bound to <code className="font-mono text-amber-300">0.0.0.0</code>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex flex-wrap items-center gap-1 rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800">
              {(
                [
                  ["all", "All"],
                  ["unhealthy", "Unhealthy"],
                  ["privileged", "Privileged"],
                  ["exposed", "0.0.0.0 Exposed"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  id={`docker-filter-${key}`}
                  type="button"
                  onClick={() => setContainerFilter(key)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    containerFilter === key
                      ? "bg-zinc-700 text-white"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <ExportMenu
              idPrefix="export-docker"
              filename="labwatch-docker-containers"
              rows={filteredContainers}
              columns={[
                { key: "hostname", label: "Host" },
                { key: "container_id", label: "Container ID" },
                { key: "name", label: "Name" },
                { key: "image", label: "Image" },
                { key: "status", label: "Status" },
                { key: "state_detail", label: "State Detail" },
                { key: "cpu_percent", label: "CPU %" },
                { key: "mem_usage_mb", label: "RAM MB" },
                { key: "mem_limit_mb", label: "RAM Limit MB" },
                { key: "ports", label: "Ports" },
                { key: "privileged", label: "Privileged" },
                { key: "exposed_all_interfaces", label: "0.0.0.0 Exposed" },
              ]}
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-5 py-2.5">Container</th>
                <th className="px-3 py-2.5">Image</th>
                <th className="px-3 py-2.5">Status / Uptime</th>
                <th className="px-3 py-2.5">CPU / RAM</th>
                <th className="px-3 py-2.5">Exposed Ports</th>
                <th className="px-5 py-2.5 text-right">Security Posture</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {filteredContainers.map((c) => {
                const memPct =
                  c.mem_limit_mb > 0
                    ? Math.min(100, Math.round((c.mem_usage_mb / c.mem_limit_mb) * 100))
                    : 0;
                const rowBg = c.privileged
                  ? "bg-red-500/[0.03] hover:bg-red-500/[0.06]"
                  : c.status === "restarting" || c.status === "exited" || c.status === "dead"
                    ? "bg-orange-500/[0.03] hover:bg-orange-500/[0.06]"
                    : "hover:bg-zinc-900/50";
                return (
                  <tr key={`${c.hostname}-${c.container_id}`} className={rowBg}>
                    <td className="px-5 py-3">
                      <div className="font-mono text-xs font-medium text-zinc-100">
                        {c.name}
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-zinc-500">
                        {c.hostname} · {c.container_id.slice(0, 12)}
                      </div>
                    </td>
                    <td className="px-3 py-3 font-mono text-[11px] text-zinc-400 max-w-[220px] truncate">
                      {c.image}
                    </td>
                    <td className="px-3 py-3 whitespace-nowrap">
                      <ContainerStatusBadge status={c.status} />
                      <div className="mt-1 font-mono text-[10px] text-zinc-500">
                        {c.status === "running"
                          ? `Up ${formatUptime(c.uptime_seconds)}`
                          : c.state_detail}
                      </div>
                    </td>
                    <td className="px-3 py-3 whitespace-nowrap">
                      <div className="font-mono text-[11px] tabular-nums text-zinc-200">
                        {c.cpu_percent.toFixed(1)}%{" "}
                        <span className="text-zinc-500">CPU</span>
                      </div>
                      <div className="mt-1 flex items-center gap-2">
                        <div className="h-1.5 w-16 overflow-hidden rounded-full bg-zinc-900">
                          <div
                            className={`h-full rounded-full ${memPct > 80 ? "bg-orange-400" : "bg-blue-400"}`}
                            style={{ width: `${memPct}%` }}
                          />
                        </div>
                        <span className="font-mono text-[10px] tabular-nums text-zinc-400">
                          {Math.round(c.mem_usage_mb)}/{Math.round(c.mem_limit_mb)} MB
                        </span>
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      {c.ports.length > 0 ? (
                        <div className="flex flex-wrap gap-1 max-w-[240px]">
                          {c.ports.map((pm) => {
                            const wildcard =
                              pm.startsWith("0.0.0.0:") ||
                              pm.startsWith(":::") ||
                              pm.startsWith("[::]:") ||
                              pm.startsWith("*:");
                            return (
                              <span
                                key={pm}
                                className={`inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[10px] tabular-nums ring-1 ring-inset ${
                                  wildcard
                                    ? "bg-amber-500/15 text-amber-300 ring-amber-500/30"
                                    : "bg-zinc-900 text-zinc-300 ring-zinc-700/80"
                                }`}
                              >
                                {pm}
                              </span>
                            );
                          })}
                        </div>
                      ) : (
                        <span className="text-zinc-600">—</span>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <div className="flex flex-wrap items-center justify-end gap-1.5">
                        {c.privileged && (
                          <span className="inline-flex items-center gap-1 rounded-md bg-red-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-300 ring-1 ring-inset ring-red-500/35">
                            <ShieldAlert className="h-3 w-3" />
                            PRIVILEGED
                          </span>
                        )}
                        {c.exposed_all_interfaces && (
                          <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-medium text-amber-300 ring-1 ring-inset ring-amber-500/30">
                            <Globe className="h-3 w-3" />
                            0.0.0.0
                          </span>
                        )}
                        {!c.privileged && !c.exposed_all_interfaces && (
                          <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-400 ring-1 ring-inset ring-emerald-500/25">
                            <ShieldCheck className="h-3 w-3" />
                            Scoped
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {data && filteredContainers.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-10 text-center text-xs text-zinc-500">
                    No Docker containers match this filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Open Ports & Drift Detection Table */}
      <section id="ports" className="panel-surface rounded-xl overflow-hidden scroll-mt-20">
        <div className="border-b border-zinc-800/80 p-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">
              Open Ports &amp; Drift Detection
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Listening sockets from <code className="font-mono text-zinc-300">ss -tulnp</code> compared against each host&apos;s approved port baseline.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1 rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800">
              {(
                [
                  ["all", "All Ports"],
                  ["unexpected", "Unexpected"],
                  ["expected", "Expected"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  id={`ports-filter-${key}`}
                  type="button"
                  onClick={() => setPortFilter(key)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    portFilter === key
                      ? "bg-zinc-700 text-white"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <ExportMenu
              idPrefix="export-ports"
              filename="labwatch-listening-ports"
              rows={filteredPorts}
              columns={[
                { key: "hostname", label: "Host" },
                { key: "protocol", label: "Protocol" },
                { key: "bind_address", label: "Bind Address" },
                { key: "port", label: "Port" },
                { key: "service_name", label: "Service" },
                { key: "process_name", label: "Process" },
                { key: "pid", label: "PID" },
                { key: "expected", label: "Expected" },
                { key: "baseline_notes", label: "Notes" },
              ]}
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-5 py-2.5">Host</th>
                <th className="px-3 py-2.5">Protocol</th>
                <th className="px-3 py-2.5">Bind Address</th>
                <th className="px-3 py-2.5">Port / Service</th>
                <th className="px-3 py-2.5">Process (PID)</th>
                <th className="px-3 py-2.5">Baseline Status</th>
                <th className="px-5 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {filteredPorts.map((p) => {
                const key = `${p.hostname}:${p.port}:${p.protocol}`;
                const busy = busyPortKey === key;
                const wildcard = isExposedAllInterfaces(p.bind_address);
                return (
                  <tr
                    key={`${p.id}-${p.hostname}-${p.protocol}-${p.bind_address}-${p.port}`}
                    className={
                      !p.expected
                        ? "bg-red-500/[0.04] hover:bg-red-500/[0.07]"
                        : "hover:bg-zinc-900/50"
                    }
                  >
                    <td className="px-5 py-3">
                      <div className="font-mono text-xs text-zinc-100">{p.hostname}</div>
                      <div className="font-mono text-[10px] text-zinc-500">
                        Seen {formatRelativeTime(p.last_seen)}
                      </div>
                    </td>
                    <td className="px-3 py-3 font-mono text-[11px] uppercase text-zinc-300">
                      {p.protocol}
                    </td>
                    <td className="px-3 py-3 font-mono text-[11px] tabular-nums">
                      <span className={wildcard ? "text-amber-300" : "text-zinc-300"}>
                        {p.bind_address}
                      </span>
                    </td>
                    <td className="px-3 py-3 whitespace-nowrap">
                      <span className="font-mono text-xs font-semibold tabular-nums text-white">
                        {p.port}
                      </span>
                      <span className="ml-2 text-[11px] text-zinc-400">
                        {p.service_name}
                      </span>
                    </td>
                    <td className="px-3 py-3 font-mono text-[11px] text-zinc-300 whitespace-nowrap">
                      {p.process_name}
                      {p.pid > 0 && <span className="ml-1 text-zinc-500">({p.pid})</span>}
                    </td>
                    <td className="px-3 py-3 whitespace-nowrap">
                      {p.expected ? (
                        <span
                          title={p.baseline_notes}
                          className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-400 ring-1 ring-inset ring-emerald-500/30"
                        >
                          <Check className="h-3 w-3" />
                          Expected
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-md bg-red-500/15 px-2 py-0.5 text-[11px] font-medium text-red-400 ring-1 ring-inset ring-red-500/30">
                          <AlertTriangle className="h-3 w-3" />
                          Unexpected
                        </span>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      {p.expected ? (
                        <button
                          id={`revoke-port-${p.hostname}-${p.port}-${p.protocol}`}
                          type="button"
                          disabled={busy}
                          onClick={() => void handleRevokeBaseline(p)}
                          className="inline-flex items-center gap-1.5 rounded-md bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-zinc-400 ring-1 ring-inset ring-zinc-700/80 transition-colors hover:bg-zinc-800 hover:text-zinc-100 cursor-pointer disabled:opacity-50"
                        >
                          <Trash2 className="h-3 w-3" />
                          Revoke
                        </button>
                      ) : (
                        <button
                          id={`approve-port-${p.hostname}-${p.port}-${p.protocol}`}
                          type="button"
                          disabled={busy}
                          onClick={() => void handleApproveBaseline(p)}
                          className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500/15 px-2.5 py-1 text-[11px] font-medium text-emerald-300 ring-1 ring-inset ring-emerald-500/35 transition-colors hover:bg-emerald-500/25 cursor-pointer disabled:opacity-50"
                        >
                          <Check className="h-3 w-3" />
                          Approve Baseline
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
              {data && filteredPorts.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-6 py-10 text-center text-xs text-zinc-500">
                    No listening ports match this filter.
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
