"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import {
  Activity,
  BellRing,
  Container,
  Flame,
  LayoutDashboard,
  Network,
  RefreshCw,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Terminal,
  Webhook,
  Zap,
} from "lucide-react";
import type { CommandSearchResponse } from "@/lib/types";
import { useSimulator } from "./SimulatorContext";

interface CommandItem {
  id: string;
  group: "Quick Actions" | "Pages" | "Hosts" | "Attacking IPs" | "Containers" | "Detection Rules";
  label: string;
  subtitle: string;
  keywords: string;
  icon: React.ComponentType<{ className?: string }>;
  tone?: string;
  run: () => void | Promise<void>;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onOpenIngestModal: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onOpenIngestModal,
}: CommandPaletteProps) {
  const router = useRouter();
  const { enabled, toggleSimulator, triggerRefresh } = useSimulator();
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [searchData, setSearchData] = useState<CommandSearchResponse | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    let active = true;
    const focusTimer = window.setTimeout(() => {
      setQuery("");
      setSelectedIndex(0);
      inputRef.current?.focus();
    }, 0);

    fetch("/api/search", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: CommandSearchResponse | null) => {
        if (active && data) setSearchData(data);
      })
      .catch(() => {});

    return () => {
      active = false;
      window.clearTimeout(focusTimer);
    };
  }, [open]);

  const navigate = useCallback(
    (href: string) => {
      onClose();
      router.push(href);
    },
    [onClose, router]
  );

  const items = useMemo<CommandItem[]>(() => {
    const list: CommandItem[] = [
      {
        id: "action-sim-toggle",
        group: "Quick Actions",
        label: `Turn Live Simulator ${enabled ? "OFF" : "ON"}`,
        subtitle: enabled
          ? "Pause synthetic SSH, UFW, Docker, and port drift bursts"
          : "Generate realistic live home lab traffic every 4s",
        keywords: "simulate traffic simulator toggle on off",
        icon: Activity,
        tone: enabled ? "text-emerald-400" : "text-zinc-400",
        run: async () => {
          await toggleSimulator();
          onClose();
        },
      },
      {
        id: "action-refresh",
        group: "Quick Actions",
        label: "Refresh Telemetry",
        subtitle: "Reload active view metrics immediately",
        keywords: "refresh reload sync data",
        icon: RefreshCw,
        run: () => {
          triggerRefresh();
          onClose();
        },
      },
      {
        id: "action-eval-rules",
        group: "Quick Actions",
        label: "Evaluate Detection Rules Now",
        subtitle: "Run threshold, port drift, and restart-loop checks",
        keywords: "evaluate rules alerts scan trigger webhook",
        icon: Zap,
        tone: "text-amber-400",
        run: async () => {
          const res = await fetch("/api/rules/evaluate", { method: "POST" });
          if (res.ok) {
            const json = (await res.json()) as {
              evaluated: number;
              triggered: unknown[];
            };
            setToast(`Evaluated ${json.evaluated} rules (${json.triggered.length} triggered)`);
            triggerRefresh();
            window.setTimeout(() => {
              setToast(null);
              onClose();
            }, 900);
          } else {
            onClose();
          }
        },
      },
      {
        id: "action-ingest-modal",
        group: "Quick Actions",
        label: "Open Collector & Ingest API Quickstart",
        subtitle: "Copy curl sample or Python collector setup command",
        keywords: "ingest api curl agent collector python",
        icon: Webhook,
        run: () => {
          onClose();
          onOpenIngestModal();
        },
      },
      {
        id: "page-overview",
        group: "Pages",
        label: "Overview",
        subtitle: "/ — KPIs, 24h chart & Live Security Event Feed",
        keywords: "home overview dashboard kpi feed",
        icon: LayoutDashboard,
        run: () => navigate("/"),
      },
      {
        id: "page-topology",
        group: "Pages",
        label: "Topology & Attack Map",
        subtitle: "/topology — Interactive host, container & attacker graph",
        keywords: "topology map graph network attack svg nodes",
        icon: Network,
        run: () => navigate("/topology"),
      },
      {
        id: "page-ssh",
        group: "Pages",
        label: "SSH & Auth Monitor",
        subtitle: "/ssh — auth.log events, attacking IPs & Fail2Ban rules",
        keywords: "ssh auth log sudo login brute force fail2ban",
        icon: Terminal,
        run: () => navigate("/ssh"),
      },
      {
        id: "page-firewall",
        group: "Pages",
        label: "UFW Firewall Monitor",
        subtitle: "/firewall — UFW BLOCK/ALLOW, top ports & blocked IPs",
        keywords: "ufw firewall block allow tcp udp port",
        icon: Flame,
        run: () => navigate("/firewall"),
      },
      {
        id: "page-infra",
        group: "Pages",
        label: "Docker & Open Ports",
        subtitle: "/infrastructure — Containers & ss -tulnp drift detection",
        keywords: "docker containers privileged ports baseline drift",
        icon: Container,
        run: () => navigate("/infrastructure"),
      },
      {
        id: "page-rules",
        group: "Pages",
        label: "Detection Rules & Alerting",
        subtitle: "/rules — Threshold rules, Discord/Slack webhooks & logs",
        keywords: "rules detection alert webhook discord slack delivery",
        icon: BellRing,
        run: () => navigate("/rules"),
      },
      {
        id: "page-settings",
        group: "Pages",
        label: "Settings",
        subtitle: "/settings — Retention policy, port baselines & API keys",
        keywords: "settings retention purge baselines api key",
        icon: Settings,
        run: () => navigate("/settings"),
      },
    ];

    for (const h of searchData?.hosts ?? []) {
      list.push({
        id: `host-${h.hostname}`,
        group: "Hosts",
        label: h.hostname,
        subtitle: `${h.ip_address} · ${h.status.toUpperCase()} · ${h.os_info}`,
        keywords: `host node server ${h.hostname} ${h.ip_address} ${h.os_info}`,
        icon: Server,
        tone:
          h.status === "online"
            ? "text-emerald-400"
            : h.status === "degraded"
              ? "text-orange-400"
              : "text-red-400",
        run: () => navigate(`/topology?node=host:${encodeURIComponent(h.hostname)}`),
      });
    }

    for (const ip of searchData?.ips ?? []) {
      list.push({
        id: `ip-${ip.ip}`,
        group: "Attacking IPs",
        label: ip.ip,
        subtitle: `SSH: ${ip.sshAttempts} · UFW: ${ip.ufwBlocks} · Total: ${ip.totalHits}`,
        keywords: `ip attacker source ${ip.ip} ssh ufw block`,
        icon: ShieldAlert,
        tone: ip.totalHits >= 20 ? "text-red-400" : "text-amber-400",
        run: () =>
          navigate(
            ip.primaryTarget === "ssh"
              ? `/ssh?search=${encodeURIComponent(ip.ip)}`
              : `/firewall?search=${encodeURIComponent(ip.ip)}`
          ),
      });
    }

    for (const c of searchData?.containers ?? []) {
      list.push({
        id: `container-${c.hostname}-${c.container_id}`,
        group: "Containers",
        label: c.name,
        subtitle: `${c.hostname} · ${c.status}${c.privileged ? " · privileged" : ""}`,
        keywords: `docker container ${c.name} ${c.hostname} ${c.status}`,
        icon: Container,
        tone:
          c.status === "restarting" || c.status === "exited" || c.status === "dead"
            ? "text-orange-400"
            : c.privileged
              ? "text-red-400"
              : "text-zinc-400",
        run: () => navigate(`/infrastructure?host=${encodeURIComponent(c.hostname)}`),
      });
    }

    for (const r of searchData?.rules ?? []) {
      list.push({
        id: `rule-${r.id}`,
        group: "Detection Rules",
        label: r.name,
        subtitle: `${r.severity} · ${r.enabled ? "Enabled" : "Disabled"} · ${r.rule_type}`,
        keywords: `rule alert ${r.name} ${r.rule_type} ${r.severity}`,
        icon: BellRing,
        tone: r.enabled ? "text-amber-400" : "text-zinc-500",
        run: () => navigate("/rules"),
      });
    }

    return list;
  }, [enabled, navigate, onClose, onOpenIngestModal, searchData, toggleSimulator, triggerRefresh]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 24);
    return items.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.subtitle.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q)
    );
  }, [items, query]);

  const safeIndex = Math.min(selectedIndex, Math.max(0, filtered.length - 1));

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((prev) =>
          filtered.length === 0 ? 0 : (prev + 1) % filtered.length
        );
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((prev) =>
          filtered.length === 0 ? 0 : (prev - 1 + filtered.length) % filtered.length
        );
      } else if (e.key === "Enter" && filtered[safeIndex]) {
        e.preventDefault();
        void filtered[safeIndex].run();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [filtered, onClose, open, safeIndex]);

  if (!open) return null;

  const grouped: Array<{ group: CommandItem["group"]; entries: Array<{ item: CommandItem; idx: number }> }> = [];
  filtered.forEach((item, idx) => {
    let g = grouped.find((x) => x.group === item.group);
    if (!g) {
      g = { group: item.group, entries: [] };
      grouped.push(g);
    }
    g.entries.push({ item, idx });
  });

  return (
    <div
      className="fixed inset-0 z-[70] flex items-start justify-center bg-black/75 p-4 pt-[12vh]"
      role="dialog"
      aria-modal="true"
      aria-label="LabWatch command palette"
      onClick={onClose}
    >
      <div
        className="panel-surface w-full max-w-xl overflow-hidden rounded-xl shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-zinc-800/80 px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-zinc-500" />
          <input
            ref={inputRef}
            id="command-palette-input"
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder="Jump to host, IP, page, rule, or toggle simulator..."
            className="w-full bg-transparent text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
          />
          <kbd className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 ring-1 ring-inset ring-zinc-700">
            ESC
          </kbd>
        </div>

        {toast && (
          <div className="border-b border-emerald-500/20 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300">
            {toast}
          </div>
        )}

        <div className="max-h-[55vh] overflow-y-auto p-2">
          {grouped.map((section) => (
            <div key={section.group} className="mb-2 last:mb-0">
              <div className="px-2.5 py-1 text-[10px] font-medium uppercase tracking-wider text-zinc-500">
                {section.group}
              </div>
              <ul className="space-y-0.5">
                {section.entries.map(({ item, idx }) => {
                  const Icon = item.icon;
                  const active = idx === safeIndex;
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onMouseEnter={() => setSelectedIndex(idx)}
                        onClick={() => void item.run()}
                        className={`flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-left transition-colors cursor-pointer ${
                          active ? "bg-zinc-800 text-white" : "text-zinc-300 hover:bg-zinc-900"
                        }`}
                      >
                        <Icon
                          className={`h-4 w-4 shrink-0 ${item.tone ?? (active ? "text-emerald-400" : "text-zinc-500")}`}
                        />
                        <div className="min-w-0 flex-1">
                          <div className="truncate font-mono text-xs font-medium">
                            {item.label}
                          </div>
                          <div className="truncate text-[11px] text-zinc-500">
                            {item.subtitle}
                          </div>
                        </div>
                        {active && (
                          <span className="font-mono text-[10px] text-zinc-400">↵</span>
                        )}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
          {filtered.length === 0 && (
            <div className="px-4 py-10 text-center text-xs text-zinc-500">
              No matching hosts, IPs, pages, or actions for &ldquo;{query}&rdquo;.
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-zinc-800/80 bg-zinc-950/60 px-4 py-2 text-[10px] text-zinc-500">
          <div className="flex items-center gap-3 font-mono">
            <span>↑↓ Navigate</span>
            <span>↵ Select</span>
            <span>Esc Close</span>
          </div>
          <span className="font-mono">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
