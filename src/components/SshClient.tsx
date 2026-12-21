"use client";

import React, { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  CheckCircle2,
  KeyRound,
  Search,
  ShieldAlert,
  Terminal,
  UserX,
} from "lucide-react";
import type { SshEventRecord } from "@/lib/types";
import { formatRelativeTime, formatTimestamp } from "@/lib/format";
import { buildFail2BanCommand, buildUfwDenyCommand } from "@/lib/network";
import { useSimulator } from "./SimulatorContext";
import { SeverityBadge } from "./Badges";
import { CopyCommandButton } from "./CopyCommandButton";
import { ExportMenu } from "./ExportMenu";

interface SshResponse {
  summary: {
    failedCount24h: number;
    acceptedCount24h: number;
    invalidUserCount24h: number;
    sudoCount24h: number;
    uniqueAttackers24h: number;
  };
  topAttackers: Array<{
    source_ip: string;
    attempts: number;
    usernames: string[];
    hosts: string[];
    last_seen: string;
  }>;
  topInvalidUsers: Array<{
    username: string;
    attempts: number;
  }>;
  events: SshEventRecord[];
  hosts: string[];
}

const EVENT_TABS = [
  { id: "All", label: "All Events" },
  { id: "failed", label: "Failed" },
  { id: "invalid_user", label: "Invalid User" },
  { id: "accepted", label: "Accepted" },
  { id: "sudo", label: "Sudo" },
] as const;

const EVENT_LABELS: Record<SshEventRecord["event_type"], string> = {
  failed_password: "Failed Password",
  invalid_user: "Invalid User",
  accepted_publickey: "Accepted Key",
  accepted_password: "Accepted PW",
  sudo_escalation: "Sudo Escalation",
};

export function SshClient() {
  const { tickCount } = useSimulator();
  const searchParams = useSearchParams();
  const paramHost = searchParams.get("host");
  const paramSearch = searchParams.get("search");
  const queryKey = `${paramHost ?? ""}|${paramSearch ?? ""}`;

  const [data, setData] = useState<SshResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [typeTab, setTypeTab] = useState<string>("All");
  const [hostFilter, setHostFilter] = useState(paramHost || "All");
  const [search, setSearch] = useState(paramSearch || "");
  const [appliedKey, setAppliedKey] = useState(queryKey);
  const [previewIp, setPreviewIp] = useState<string | null>(null);

  if (appliedKey !== queryKey) {
    setAppliedKey(queryKey);
    if (paramHost) setHostFilter(paramHost);
    if (paramSearch !== null) setSearch(paramSearch);
  }

  const fetchData = useCallback(async () => {
    const params = new URLSearchParams();
    if (typeTab !== "All") params.set("type", typeTab);
    if (hostFilter !== "All") params.set("host", hostFilter);
    if (search.trim()) params.set("search", search.trim());
    params.set("limit", "120");
    try {
      const res = await fetch(`/api/ssh?${params.toString()}`, { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as SshResponse;
      setData(json);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load SSH telemetry");
    }
  }, [typeTab, hostFilter, search]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fetchData();
    }, search ? 180 : 0);
    return () => window.clearTimeout(timer);
  }, [fetchData, tickCount, search]);

  const summary = data?.summary ?? {
    failedCount24h: 0,
    acceptedCount24h: 0,
    invalidUserCount24h: 0,
    sudoCount24h: 0,
    uniqueAttackers24h: 0,
  };

  const maxUserAttempts = Math.max(
    1,
    ...(data?.topInvalidUsers.map((u) => u.attempts) ?? [1])
  );

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            SSH &amp; Auth Monitor
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Parsed <code className="font-mono text-zinc-300">/var/log/auth.log</code> telemetry, brute-force attackers, sudo escalations, and instant UFW/Fail2Ban remediation commands.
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
            <span className="text-xs font-medium text-zinc-400">Failed Logins (24h)</span>
            <ShieldAlert className="h-4 w-4 text-red-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-red-400">
            {data ? summary.failedCount24h.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            From {summary.uniqueAttackers24h} unique source IPs
          </div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Accepted Logins (24h)</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-emerald-400">
            {data ? summary.acceptedCount24h.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            Verified publickey &amp; password sessions
          </div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Invalid Usernames (24h)</span>
            <UserX className="h-4 w-4 text-orange-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-orange-400">
            {data ? summary.invalidUserCount24h.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            Non-existent accounts probed on sshd
          </div>
        </div>

        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Sudo Escalations (24h)</span>
            <KeyRound className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-amber-400">
            {data ? summary.sudoCount24h.toLocaleString() : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            Privileged commands executed via sudo
          </div>
        </div>
      </section>

      {/* Attackers + Invalid Users */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <section className="panel-surface xl:col-span-2 rounded-xl overflow-hidden">
          <div className="border-b border-zinc-800/80 px-5 py-4">
            <h2 className="text-sm font-semibold text-zinc-100">
              Top Attacking Source IPs
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Copy a ready-to-run UFW deny rule or Fail2Ban command for any offending IP.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-5 py-2.5">Source IP</th>
                  <th className="px-3 py-2.5">Attempts</th>
                  <th className="px-3 py-2.5">Targeted Users</th>
                  <th className="px-3 py-2.5">Last Seen</th>
                  <th className="px-5 py-2.5 text-right">Quick Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {data?.topAttackers.map((att) => {
                  const ufwCmd = buildUfwDenyCommand(att.source_ip);
                  const f2bCmd = buildFail2BanCommand(att.source_ip);
                  const showingCmd = previewIp === att.source_ip;
                  return (
                    <React.Fragment key={att.source_ip}>
                      <tr className="hover:bg-zinc-900/50">
                        <td className="px-5 py-3">
                          <div className="font-mono text-xs font-medium tabular-nums text-red-300">
                            {att.source_ip}
                          </div>
                          <div className="mt-0.5 font-mono text-[10px] text-zinc-500">
                            {att.hosts.join(", ")}
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono font-semibold tabular-nums text-zinc-100">
                          {att.attempts}
                        </td>
                        <td className="px-3 py-3">
                          <div className="flex flex-wrap gap-1 max-w-[200px]">
                            {att.usernames.slice(0, 4).map((u) => (
                              <span
                                key={u}
                                className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300"
                              >
                                {u}
                              </span>
                            ))}
                            {att.usernames.length > 4 && (
                              <span className="text-[10px] text-zinc-500">
                                +{att.usernames.length - 4}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono text-[11px] tabular-nums text-zinc-400 whitespace-nowrap">
                          {formatRelativeTime(att.last_seen)}
                        </td>
                        <td className="px-5 py-3">
                          <div className="flex items-center justify-end gap-1.5">
                            {ufwCmd && (
                              <CopyCommandButton
                                id={`copy-ufw-${att.source_ip.replace(/[^a-zA-Z0-9_-]/g, "-")}`}
                                command={ufwCmd}
                                label="UFW Deny"
                                variant="danger"
                              />
                            )}
                            {f2bCmd && (
                              <CopyCommandButton
                                id={`copy-f2b-${att.source_ip.replace(/[^a-zA-Z0-9_-]/g, "-")}`}
                                command={f2bCmd}
                                label="Fail2Ban"
                                variant="subtle"
                              />
                            )}
                            {(ufwCmd || f2bCmd) && (
                              <button
                                type="button"
                                onClick={() =>
                                  setPreviewIp(showingCmd ? null : att.source_ip)
                                }
                                className="rounded-md px-2 py-1 text-[11px] text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:bg-zinc-800 hover:text-zinc-200 cursor-pointer"
                              >
                                {showingCmd ? "Hide" : "CLI"}
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                      {showingCmd && (ufwCmd || f2bCmd) && (
                        <tr className="bg-zinc-950/80">
                          <td colSpan={5} className="px-5 py-3 space-y-1.5">
                            {ufwCmd && (
                              <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-zinc-300">
                                <span className="truncate">{ufwCmd}</span>
                                <span className="text-[10px] text-zinc-500">UFW</span>
                              </div>
                            )}
                            {f2bCmd && (
                              <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-zinc-300">
                                <span className="truncate">{f2bCmd}</span>
                                <span className="text-[10px] text-zinc-500">Fail2Ban</span>
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
                {data && data.topAttackers.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-5 py-8 text-center text-xs text-zinc-500">
                      No attacking source IPs recorded in the last 24 hours.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel-surface rounded-xl p-5">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Top Probed Usernames
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Targeted accounts over 24 hours
              </p>
            </div>
            <Terminal className="h-4 w-4 text-zinc-500" />
          </div>

          <ul className="space-y-3">
            {data?.topInvalidUsers.map((item) => {
              const pct = Math.max(4, Math.round((item.attempts / maxUserAttempts) * 100));
              return (
                <li key={item.username}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <span className="font-mono text-zinc-200">{item.username}</span>
                    <span className="font-mono tabular-nums text-zinc-400">
                      {item.attempts}
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-zinc-900">
                    <div
                      className="h-full rounded-full bg-orange-500/80 transition-all duration-300"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </li>
              );
            })}
            {data && data.topInvalidUsers.length === 0 && (
              <li className="py-6 text-center text-xs text-zinc-500">No username probes yet.</li>
            )}
          </ul>
        </section>
      </div>

      {/* Parsed auth.log Events */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="border-b border-zinc-800/80 p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-100">
              Auth.log Event Stream
            </h2>
            <div className="flex items-center gap-3">
              <span className="font-mono text-xs tabular-nums text-zinc-500">
                {data ? `${data.events.length} entries` : "Loading..."}
              </span>
              <ExportMenu
                idPrefix="export-ssh"
                filename="labwatch-ssh-events"
                rows={data?.events ?? []}
                columns={[
                  { key: "timestamp", label: "Timestamp" },
                  { key: "hostname", label: "Host" },
                  { key: "event_type", label: "Event Type" },
                  { key: "username", label: "Username" },
                  { key: "source_ip", label: "Source IP" },
                  { key: "port", label: "Port" },
                  { key: "auth_method", label: "Auth Method" },
                  { key: "command", label: "Command" },
                  { key: "severity", label: "Severity" },
                  { key: "raw_log", label: "Raw Log" },
                ]}
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex flex-wrap items-center gap-1 rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800">
              {EVENT_TABS.map((tab) => (
                <button
                  key={tab.id}
                  id={`ssh-tab-${tab.id}`}
                  type="button"
                  onClick={() => setTypeTab(tab.id)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                    typeTab === tab.id
                      ? "bg-zinc-700 text-white"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative min-w-[200px] flex-1 max-w-xs">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                id="ssh-search"
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search user, IP, command..."
                className="w-full rounded-lg bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
              />
            </div>

            <select
              id="ssh-host"
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
              aria-label="Filter SSH events by host"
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
                <th className="px-3 py-2.5 whitespace-nowrap">Event Type</th>
                <th className="px-3 py-2.5 whitespace-nowrap">User</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Source IP</th>
                <th className="px-3 py-2.5">Method / Command</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Severity</th>
                <th className="px-4 py-2.5 text-right whitespace-nowrap">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {data?.events.map((ev) => {
                const isOffending =
                  (ev.event_type === "failed_password" || ev.event_type === "invalid_user") &&
                  ev.source_ip &&
                  ev.source_ip !== "local";
                return (
                  <tr key={ev.id} className="hover:bg-zinc-900/50">
                    <td className="px-4 py-2.5 font-mono text-[11px] tabular-nums text-zinc-400 whitespace-nowrap">
                      {formatTimestamp(ev.timestamp)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-200 whitespace-nowrap">
                      {ev.hostname}
                    </td>
                    <td className="px-3 py-2.5 text-[11px] font-medium text-zinc-300 whitespace-nowrap">
                      {EVENT_LABELS[ev.event_type] ?? ev.event_type}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-100 whitespace-nowrap">
                      {ev.username}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] tabular-nums text-zinc-300 whitespace-nowrap">
                      {ev.source_ip || "local"}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-400 max-w-xs truncate">
                      {ev.command || ev.auth_method || "—"}
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      {(() => {
                        const rowUfwCmd = isOffending
                          ? buildUfwDenyCommand(ev.source_ip)
                          : null;
                        return rowUfwCmd ? (
                          <CopyCommandButton
                            command={rowUfwCmd}
                            label="Block IP"
                            variant="subtle"
                          />
                        ) : (
                          <span className="text-zinc-600">—</span>
                        );
                      })()}
                    </td>
                  </tr>
                );
              })}
              {data && data.events.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-6 py-10 text-center text-xs text-zinc-500">
                    No matching auth.log events found.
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
