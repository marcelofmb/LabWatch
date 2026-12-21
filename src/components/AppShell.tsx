"use client";

import React, { useEffect, useState, useSyncExternalStore } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Container,
  Flame,
  LayoutDashboard,
  Menu,
  RefreshCw,
  Server,
  Shield,
  Terminal,
  Webhook,
  X,
} from "lucide-react";
import type { HostRecord } from "@/lib/types";
import { useSimulator } from "./SimulatorContext";
import { CopyCommandButton } from "./CopyCommandButton";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard, description: "KPIs & Live Feed" },
  { href: "/ssh", label: "SSH & Auth", icon: Terminal, description: "auth.log & Attackers" },
  { href: "/firewall", label: "UFW Firewall", icon: Flame, description: "Blocks & Top Ports" },
  {
    href: "/infrastructure",
    label: "Docker & Ports",
    icon: Container,
    description: "Containers & Drift",
  },
] as const;

const emptySubscribe = () => () => {};

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { enabled, toggling, tickCount, lastUpdated, toggleSimulator, triggerRefresh } =
    useSimulator();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [ingestModalOpen, setIngestModalOpen] = useState(false);
  const [hosts, setHosts] = useState<HostRecord[]>([]);
  const origin = useSyncExternalStore(
    emptySubscribe,
    () => window.location.origin,
    () => "http://localhost:3000"
  );

  useEffect(() => {
    let active = true;
    fetch("/api/overview?limit=1", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { hosts?: HostRecord[] } | null) => {
        if (active && data?.hosts) {
          setHosts(data.hosts);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [tickCount]);

  const activeNav =
    NAV_ITEMS.find((item) =>
      item.href === "/" ? pathname === "/" : pathname.startsWith(item.href)
    ) ?? NAV_ITEMS[0];

  const sampleCurl = `curl -X POST ${origin}/api/ingest \\
  -H "Content-Type: application/json" \\
  -d '{"hostname":"ubuntu-lab01","ssh":[{"event_type":"failed_password","username":"root","source_ip":"203.0.113.10","port":44211}]}'`;

  const formattedClock = lastUpdated
    ? lastUpdated.toLocaleTimeString("en-GB", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      })
    : "--:--:--";

  return (
    <div className="flex min-h-screen bg-[#09090b] text-zinc-100">
      {/* Mobile Drawer Backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-60 flex-col border-r border-zinc-800/80 bg-[#0c0d10] transition-transform duration-200 lg:static lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-14 items-center justify-between border-b border-zinc-800/80 px-4">
          <Link
            href="/"
            className="flex items-center gap-2.5 text-zinc-100 hover:text-white"
            onClick={() => setSidebarOpen(false)}
          >
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-zinc-900 ring-1 ring-inset ring-zinc-700">
              <Shield className="h-4 w-4 text-emerald-400" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight leading-none">LabWatch</div>
              <div className="mt-0.5 text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                Linux SecOps
              </div>
            </div>
          </Link>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="rounded-md p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary navigation">
          <div className="px-2 pb-1.5 text-[10px] font-medium uppercase tracking-wider text-zinc-500">
            Monitors
          </div>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive =
              item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setSidebarOpen(false)}
                className={`group flex items-center gap-3 rounded-lg px-2.5 py-2 text-sm transition-colors ${
                  isActive
                    ? "bg-zinc-800/90 text-white ring-1 ring-inset ring-zinc-700/80"
                    : "text-zinc-400 hover:bg-zinc-900 hover:text-zinc-100"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isActive ? "text-emerald-400" : "text-zinc-500 group-hover:text-zinc-300"
                  }`}
                />
                <div className="min-w-0">
                  <div className="truncate font-medium leading-tight">{item.label}</div>
                  <div className="truncate text-[11px] text-zinc-500">{item.description}</div>
                </div>
              </Link>
            );
          })}
        </nav>

        {/* Monitored Hosts Mini-List */}
        <div className="border-t border-zinc-800/80 p-3">
          <div className="mb-2 flex items-center justify-between px-2">
            <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-500">
              Lab Nodes ({hosts.length})
            </span>
            <Server className="h-3 w-3 text-zinc-600" />
          </div>
          <ul className="space-y-1 max-h-48 overflow-y-auto">
            {hosts.map((host) => {
              const dotCls =
                host.status === "online"
                  ? "bg-emerald-400"
                  : host.status === "degraded"
                    ? "bg-orange-400"
                    : "bg-red-400";
              return (
                <li
                  key={host.hostname}
                  className="flex items-center justify-between rounded-md px-2 py-1.5 text-xs hover:bg-zinc-900/80"
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotCls}`} />
                    <span className="truncate font-mono text-[11px] text-zinc-300">
                      {host.hostname}
                    </span>
                  </div>
                  <span className="ml-2 shrink-0 font-mono text-[10px] tabular-nums text-zinc-500">
                    {host.ip_address === "unknown" ? "—" : host.ip_address.split(".").slice(-1)[0] ? host.ip_address : "—"}
                  </span>
                </li>
              );
            })}
            {hosts.length === 0 && (
              <li className="px-2 py-1 text-[11px] text-zinc-500">Loading hosts...</li>
            )}
          </ul>
        </div>

        <div className="border-t border-zinc-800/80 p-3">
          <button
            id="open-ingest-modal-sidebar"
            type="button"
            onClick={() => setIngestModalOpen(true)}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-zinc-900 px-3 py-2 text-xs font-medium text-zinc-300 ring-1 ring-inset ring-zinc-800 transition-colors hover:bg-zinc-800 hover:text-white cursor-pointer"
          >
            <Webhook className="h-3.5 w-3.5 text-zinc-400" />
            Collector &amp; Ingest API
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-zinc-800/80 bg-[#09090b]/95 px-4 backdrop-blur supports-[backdrop-filter]:bg-[#09090b]/85 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-sm">
              <span className="hidden font-mono text-xs text-zinc-500 sm:inline">
                labwatch /
              </span>
              <span className="truncate font-medium text-zinc-100">{activeNav.label}</span>
            </div>
            <span className="hidden items-center gap-1.5 font-mono text-[11px] tabular-nums text-zinc-500 md:inline-flex">
              <span className="h-1.5 w-1.5 rounded-full bg-zinc-600" />
              Synced {formattedClock}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              id="simulator-toggle"
              type="button"
              onClick={toggleSimulator}
              disabled={toggling}
              aria-pressed={enabled}
              className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap ${
                enabled
                  ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-inset ring-emerald-500/40 hover:bg-emerald-500/20"
                  : "bg-zinc-900 text-zinc-300 ring-1 ring-inset ring-zinc-700 hover:bg-zinc-800 hover:text-white"
              }`}
            >
              <Activity
                className={`h-3.5 w-3.5 ${enabled ? "text-emerald-400 animate-pulse" : "text-zinc-500"}`}
              />
              <span className="hidden sm:inline">Simulate Home Lab Traffic:</span>
              <span className="sm:hidden">Simulate:</span>
              <span className={`font-mono font-semibold ${enabled ? "text-emerald-300" : "text-zinc-400"}`}>
                {enabled ? "ON" : "OFF"}
              </span>
            </button>

            <button
              id="manual-refresh"
              type="button"
              onClick={triggerRefresh}
              title="Refresh telemetry"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-zinc-900 text-zinc-400 ring-1 ring-inset ring-zinc-800 transition-colors hover:bg-zinc-800 hover:text-zinc-100 cursor-pointer"
              aria-label="Refresh telemetry"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6">
          {children}
        </main>
      </div>

      {/* Ingest API Quickstart Modal */}
      {ingestModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="ingest-modal-title"
          onClick={() => setIngestModalOpen(false)}
        >
          <div
            className="panel-surface w-full max-w-2xl rounded-xl p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-zinc-800/80 pb-4">
              <div>
                <h2 id="ingest-modal-title" className="text-base font-semibold text-white">
                  Collector &amp; Ingestion API
                </h2>
                <p className="mt-1 text-xs text-zinc-400">
                  Ship Linux telemetry batches from Ubuntu/Debian hosts to{" "}
                  <code className="font-mono text-zinc-200">POST /api/ingest</code>.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIngestModalOpen(false)}
                className="rounded-md p-1 text-zinc-400 hover:bg-zinc-800 hover:text-white cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-4 text-xs">
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-medium text-zinc-300">
                    1. Send a test SSH event via curl
                  </span>
                  <CopyCommandButton command={sampleCurl} label="Copy curl" variant="subtle" />
                </div>
                <pre className="overflow-x-auto rounded-lg bg-[#09090b] p-3 font-mono text-[11px] leading-relaxed text-zinc-300 ring-1 ring-inset ring-zinc-800">
                  {sampleCurl}
                </pre>
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-medium text-zinc-300">
                    2. Run the standalone Python 3 agent
                  </span>
                  <CopyCommandButton
                    command={`LABWATCH_URL=${origin} HOSTNAME=$(hostname) python3 agent/collector.py --once`}
                    label="Copy command"
                    variant="subtle"
                  />
                </div>
                <pre className="overflow-x-auto rounded-lg bg-[#09090b] p-3 font-mono text-[11px] leading-relaxed text-zinc-300 ring-1 ring-inset ring-zinc-800">{`LABWATCH_URL=${origin} \\
LABWATCH_API_KEY="" \\
HOSTNAME=$(hostname) \\
python3 agent/collector.py --once`}</pre>
              </div>

              <div className="rounded-lg bg-zinc-900/70 p-3 text-zinc-400 ring-1 ring-inset ring-zinc-800">
                Set <code className="font-mono text-zinc-200">LABWATCH_API_KEY</code> in{" "}
                <code className="font-mono text-zinc-200">.env</code> to require the{" "}
                <code className="font-mono text-zinc-200">X-API-Key</code> header on{" "}
                <code className="font-mono text-zinc-200">POST /api/ingest</code>. See{" "}
                <code className="font-mono text-zinc-200">agent/labwatch-collector.service</code>{" "}
                for systemd deployment.
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
