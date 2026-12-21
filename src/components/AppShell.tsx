"use client";

import React, { useEffect, useState, useSyncExternalStore } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BellRing,
  Container,
  Flame,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Network,
  RefreshCw,
  Search,
  Server,
  Settings,
  Shield,
  Terminal,
  Webhook,
  X,
} from "lucide-react";
import type { HostRecord } from "@/lib/types";
import { useSimulator } from "./SimulatorContext";
import { CopyCommandButton } from "./CopyCommandButton";
import { CommandPalette } from "./CommandPalette";

const MONITOR_NAV = [
  { href: "/", label: "Overview", icon: LayoutDashboard, description: "KPIs & Live Feed" },
  { href: "/topology", label: "Topology Map", icon: Network, description: "Hosts & Attack Graph" },
  { href: "/ssh", label: "SSH & Auth", icon: Terminal, description: "auth.log & Attackers" },
  { href: "/firewall", label: "UFW Firewall", icon: Flame, description: "Blocks & Top Ports" },
  {
    href: "/infrastructure",
    label: "Docker & Ports",
    icon: Container,
    description: "Containers & Drift",
  },
] as const;

const ADMIN_NAV = [
  { href: "/rules", label: "Rules & Alerts", icon: BellRing, description: "Thresholds & Webhooks" },
  { href: "/settings", label: "Settings", icon: Settings, description: "Retention & API Keys" },
] as const;

const ALL_NAV = [...MONITOR_NAV, ...ADMIN_NAV];

const emptySubscribe = () => () => {};

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const {
    enabled,
    toggling,
    tickCount,
    lastUpdated,
    authStatus,
    loginWithApiKey,
    logout,
    toggleSimulator,
    triggerRefresh,
  } = useSimulator();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [ingestModalOpen, setIngestModalOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [hosts, setHosts] = useState<HostRecord[]>([]);
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authenticating, setAuthenticating] = useState(false);
  const origin = useSyncExternalStore(
    emptySubscribe,
    () => window.location.origin,
    () => "http://localhost:3000"
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (authStatus !== "authenticated") return;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [authStatus]);

  useEffect(() => {
    if (authStatus !== "authenticated") return;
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
  }, [tickCount, authStatus]);

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiKeyInput.trim() || authenticating) return;
    setAuthenticating(true);
    setAuthError(null);
    const res = await loginWithApiKey(apiKeyInput.trim());
    setAuthenticating(false);
    if (!res.ok) {
      setAuthError(res.error || "Invalid API key");
      return;
    }
    setApiKeyInput("");
  };

  const activeNav =
    ALL_NAV.find((item) =>
      item.href === "/" ? pathname === "/" : pathname.startsWith(item.href)
    ) ?? ALL_NAV[0];

  const sampleCurl = `curl -X POST ${origin}/api/ingest \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: <LABWATCH_API_KEY>" \\
  -d '{"hostname":"ubuntu-lab01","ssh":[{"event_type":"failed_password","username":"root","source_ip":"203.0.113.10","port":44211}]}'`;

  const formattedClock = lastUpdated
    ? lastUpdated.toLocaleTimeString("en-GB", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      })
    : "--:--:--";

  const renderNavLink = (item: (typeof ALL_NAV)[number]) => {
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
  };

  if (authStatus === "checking") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#09090b] px-4 text-zinc-100">
        <div className="panel-surface flex items-center gap-3 rounded-xl px-5 py-4 text-xs text-zinc-300">
          <Shield className="h-4 w-4 text-emerald-400 animate-pulse" />
          <span>Verifying LabWatch session...</span>
        </div>
      </div>
    );
  }

  if (authStatus !== "authenticated") {
    const isUnconfigured = authStatus === "unconfigured";
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#09090b] px-4 text-zinc-100">
        <div className="panel-surface w-full max-w-md rounded-xl p-6 shadow-2xl">
          <div className="flex items-center gap-3 border-b border-zinc-800/80 pb-4">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-zinc-900 ring-1 ring-inset ring-zinc-700">
              <Lock className="h-5 w-5 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-base font-semibold tracking-tight text-white">
                LabWatch Console Locked
              </h1>
              <p className="text-xs text-zinc-400">
                Fail-closed security perimeter active
              </p>
            </div>
          </div>

          {isUnconfigured ? (
            <div className="mt-4 space-y-3 text-xs text-zinc-300">
              <div className="rounded-lg bg-red-500/10 p-3 text-red-200 ring-1 ring-inset ring-red-500/30">
                Server <code className="font-mono font-semibold">LABWATCH_API_KEY</code> is
                missing or blank. API routes and telemetry ingestion fail closed until configured.
              </div>
              <p className="text-zinc-400 leading-relaxed">
                Set a strong secret in <code className="font-mono text-zinc-200">.env</code> (e.g.{" "}
                <code className="font-mono text-zinc-200">openssl rand -hex 32</code>) and restart
                LabWatch.
              </p>
            </div>
          ) : (
            <form onSubmit={handleLoginSubmit} className="mt-5 space-y-4">
              <div>
                <label
                  htmlFor="labwatch-unlock-key"
                  className="mb-1.5 block text-xs font-medium text-zinc-300"
                >
                  Master API Key (<code className="font-mono text-zinc-400">LABWATCH_API_KEY</code>)
                </label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
                  <input
                    id="labwatch-unlock-key"
                    type="password"
                    required
                    autoFocus
                    value={apiKeyInput}
                    onChange={(e) => setApiKeyInput(e.target.value)}
                    placeholder="Enter server LABWATCH_API_KEY"
                    className="w-full rounded-lg bg-zinc-950 py-2 pl-9 pr-3 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800 focus:ring-emerald-500/50 focus:outline-none"
                  />
                </div>
              </div>

              {authError && (
                <div className="rounded-lg bg-red-500/10 px-3 py-2 text-xs text-red-300 ring-1 ring-inset ring-red-500/30">
                  {authError}
                </div>
              )}

              <button
                id="labwatch-unlock-submit"
                type="submit"
                disabled={authenticating || !apiKeyInput.trim()}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500/20 px-4 py-2 text-xs font-medium text-emerald-300 ring-1 ring-inset ring-emerald-500/40 hover:bg-emerald-500/30 disabled:opacity-50 cursor-pointer"
              >
                {authenticating ? "Authenticating..." : "Unlock LabWatch Session"}
              </button>
            </form>
          )}
        </div>
      </div>
    );
  }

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

      {/* Left Sidebar (sticky full-height on desktop so nodes & actions stay reachable) */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-60 flex-col border-r border-zinc-800/80 bg-[#0c0d10] transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-zinc-800/80 px-4">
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

        <nav className="flex-1 overflow-y-auto space-y-4 p-3" aria-label="Primary navigation">
          <div className="space-y-1">
            <div className="px-2 pb-1 text-[10px] font-medium uppercase tracking-wider text-zinc-500">
              Monitors
            </div>
            {MONITOR_NAV.map(renderNavLink)}
          </div>

          <div className="space-y-1">
            <div className="px-2 pb-1 text-[10px] font-medium uppercase tracking-wider text-zinc-500">
              Automation &amp; Admin
            </div>
            {ADMIN_NAV.map(renderNavLink)}
          </div>
        </nav>

        {/* Monitored Hosts Mini-List */}
        <div className="shrink-0 border-t border-zinc-800/80 p-3">
          <div className="mb-2 flex items-center justify-between px-2">
            <span className="text-[10px] font-medium uppercase tracking-wider text-zinc-500">
              Lab Nodes ({hosts.length})
            </span>
            <Server className="h-3 w-3 text-zinc-600" />
          </div>
          <ul className="space-y-0.5 max-h-36 overflow-y-auto">
            {hosts.map((host) => {
              const dotCls =
                host.status === "online"
                  ? "bg-emerald-400"
                  : host.status === "degraded"
                    ? "bg-orange-400"
                    : "bg-red-400";
              return (
                <li key={host.hostname}>
                  <Link
                    href={`/topology?node=host:${encodeURIComponent(host.hostname)}`}
                    onClick={() => setSidebarOpen(false)}
                    className="flex items-center justify-between rounded-md px-2 py-1.5 text-xs transition-colors hover:bg-zinc-900/90"
                  >
                    <div className="flex min-w-0 items-center gap-2">
                      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotCls}`} />
                      <span className="truncate font-mono text-[11px] text-zinc-300">
                        {host.hostname}
                      </span>
                    </div>
                    <span className="ml-2 shrink-0 font-mono text-[10px] tabular-nums text-zinc-500">
                      {host.ip_address === "unknown" ? "—" : host.ip_address}
                    </span>
                  </Link>
                </li>
              );
            })}
            {hosts.length === 0 && (
              <li className="px-2 py-1 text-[11px] text-zinc-500">Loading hosts...</li>
            )}
          </ul>
        </div>

        <div className="shrink-0 border-t border-zinc-800/80 p-3">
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
            <span className="hidden items-center gap-1.5 font-mono text-[11px] tabular-nums text-zinc-500 xl:inline-flex">
              <span className="h-1.5 w-1.5 rounded-full bg-zinc-600" />
              Synced {formattedClock}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              id="command-palette-trigger"
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="inline-flex h-8 items-center gap-2 rounded-lg bg-zinc-900 px-2.5 text-xs text-zinc-400 ring-1 ring-inset ring-zinc-800 transition-colors hover:bg-zinc-800 hover:text-zinc-100 cursor-pointer whitespace-nowrap"
              aria-label="Open command palette"
            >
              <Search className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Jump...</span>
              <kbd className="hidden rounded bg-zinc-950 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 ring-1 ring-inset ring-zinc-700 sm:inline">
                ⌘K
              </kbd>
            </button>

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

            <button
              id="session-logout"
              type="button"
              onClick={() => void logout()}
              title="Lock console / Sign out"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-zinc-900 text-zinc-400 ring-1 ring-inset ring-zinc-800 transition-colors hover:bg-zinc-800 hover:text-red-300 cursor-pointer"
              aria-label="Lock console and sign out"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6">
          {children}
        </main>
      </div>

      {/* Cmd/Ctrl + K Command Palette */}
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onOpenIngestModal={() => setIngestModalOpen(true)}
      />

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
                    command={`LABWATCH_URL=${origin} LABWATCH_API_KEY=<LABWATCH_API_KEY> HOSTNAME=$(hostname) python3 agent/collector.py --once`}
                    label="Copy command"
                    variant="subtle"
                  />
                </div>
                <pre className="overflow-x-auto rounded-lg bg-[#09090b] p-3 font-mono text-[11px] leading-relaxed text-zinc-300 ring-1 ring-inset ring-zinc-800">{`LABWATCH_URL=${origin} \\
LABWATCH_API_KEY=<LABWATCH_API_KEY> \\
HOSTNAME=$(hostname) \\
python3 agent/collector.py --once`}</pre>
              </div>

              <div className="rounded-lg bg-zinc-900/70 p-3 text-zinc-400 ring-1 ring-inset ring-zinc-800">
                Manage API keys and retention policies on the{" "}
                <Link
                  href="/settings"
                  onClick={() => setIngestModalOpen(false)}
                  className="text-zinc-200 underline decoration-zinc-600 hover:text-white"
                >
                  Settings
                </Link>{" "}
                page, or set <code className="font-mono text-zinc-200">LABWATCH_API_KEY</code> in{" "}
                <code className="font-mono text-zinc-200">.env</code>.
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
