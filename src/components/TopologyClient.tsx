"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  AlertTriangle,
  Check,
  Container,
  ExternalLink,
  Globe,
  Maximize2,
  Minus,
  Network,
  Plus,
  RotateCcw,
  Server,
  ShieldAlert,
  X,
} from "lucide-react";
import type {
  ListeningPortRecord,
  Severity,
  TopologyResponse,
} from "@/lib/types";
import { formatRelativeTime, formatTimestamp, formatUptime } from "@/lib/format";
import { buildFail2BanCommand, buildUfwDenyCommand } from "@/lib/network";
import { useSimulator } from "./SimulatorContext";
import {
  CategoryBadge,
  ContainerStatusBadge,
  SeverityBadge,
  StatusBadge,
} from "./Badges";
import { CopyCommandButton } from "./CopyCommandButton";
import { ExportMenu } from "./ExportMenu";

const SEV_COLOR: Record<Severity, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#f59e0b",
  Low: "#3b82f6",
  Healthy: "#10b981",
};

interface Pos {
  x: number;
  y: number;
}

const NODE_W_HOST = 196;
const NODE_H_HOST = 74;
const NODE_W_ATTACKER = 172;
const NODE_H_ATTACKER = 58;
const NODE_W_CONTAINER = 186;
const NODE_H_CONTAINER = 56;

export function TopologyClient() {
  const { tickCount, triggerRefresh } = useSimulator();
  const searchParams = useSearchParams();
  const paramNode = searchParams.get("node");

  const [data, setData] = useState<TopologyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showAttackers, setShowAttackers] = useState(true);
  const [showContainers, setShowContainers] = useState(true);
  const [animateEdges, setAnimateEdges] = useState(true);
  const [sevFilter, setSevFilter] = useState<"All" | "Critical" | "High" | "Medium">("All");
  const [zoom, setZoom] = useState(1);
  const [offsets, setOffsets] = useState<Record<string, Pos>>({});
  const [hoveredNode, setHoveredNode] = useState<string | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(paramNode);
  const [appliedParamNode, setAppliedParamNode] = useState<string | null>(paramNode);
  const [busyPortKey, setBusyPortKey] = useState<string | null>(null);

  if (appliedParamNode !== paramNode) {
    setAppliedParamNode(paramNode);
    if (paramNode) setSelectedNodeId(paramNode);
  }

  const dragRef = useRef<{
    id: string;
    startClientX: number;
    startClientY: number;
    origOffset: Pos;
    moved: boolean;
  } | null>(null);

  const fetchData = useCallback(async () => {
    try {
      const res = await fetch("/api/topology", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as TopologyResponse;
      setData(json);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load topology");
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fetchData();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [fetchData, tickCount]);

  useEffect(() => {
    if (!selectedNodeId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelectedNodeId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedNodeId]);

  const layout = useMemo(() => {
    const hosts = data?.hosts ?? [];
    const attackers = showAttackers ? data?.attackers ?? [] : [];
    const flaggedContainers: Array<{
      id: string;
      hostname: string;
      container: TopologyResponse["hosts"][number]["containers"][number];
    }> = [];

    if (showContainers) {
      for (const h of hosts) {
        for (const c of h.containers) {
          if (
            c.privileged ||
            c.exposed_all_interfaces ||
            ["restarting", "exited", "dead"].includes(c.status)
          ) {
            flaggedContainers.push({
              id: `container:${h.hostname}:${c.container_id}`,
              hostname: h.hostname,
              container: c,
            });
          }
        }
      }
    }

    const maxCol = Math.max(hosts.length, attackers.length, flaggedContainers.length, 4);
    const canvasH = Math.max(540, maxCol * 90 + 110);
    const canvasW = 1100;

    const distributeY = (count: number, nodeH: number) => {
      if (count === 0) return [];
      const usableH = canvasH - 100;
      const step = count === 1 ? 0 : usableH / (count - 1);
      return Array.from({ length: count }, (_, idx) =>
        count === 1 ? canvasH / 2 : 50 + idx * step + nodeH * 0
      );
    };

    const positions = new Map<string, Pos>();
    const sizes = new Map<string, { w: number; h: number }>();

    const attYs = distributeY(attackers.length, NODE_H_ATTACKER);
    attackers.forEach((a, i) => {
      const id = `ip:${a.ip}`;
      const off = offsets[id] ?? { x: 0, y: 0 };
      positions.set(id, { x: 118 + off.x, y: attYs[i] + off.y });
      sizes.set(id, { w: NODE_W_ATTACKER, h: NODE_H_ATTACKER });
    });

    const hostYs = distributeY(hosts.length, NODE_H_HOST);
    hosts.forEach((h, i) => {
      const id = `host:${h.hostname}`;
      const off = offsets[id] ?? { x: 0, y: 0 };
      positions.set(id, { x: canvasW / 2 + off.x, y: hostYs[i] + off.y });
      sizes.set(id, { w: NODE_W_HOST, h: NODE_H_HOST });
    });

    const contYs = distributeY(flaggedContainers.length, NODE_H_CONTAINER);
    flaggedContainers.forEach((fc, i) => {
      const off = offsets[fc.id] ?? { x: 0, y: 0 };
      positions.set(fc.id, { x: canvasW - 122 + off.x, y: contYs[i] + off.y });
      sizes.set(fc.id, { w: NODE_W_CONTAINER, h: NODE_H_CONTAINER });
    });

    const sevMatches = (s: Severity) => {
      if (sevFilter === "All") return true;
      if (sevFilter === "Critical") return s === "Critical";
      if (sevFilter === "High") return s === "Critical" || s === "High";
      return s === "Critical" || s === "High" || s === "Medium";
    };

    const visibleEdges = (data?.edges ?? []).filter((e) => {
      if (e.kind === "attack" && !showAttackers) return false;
      if (e.kind === "container" && !showContainers) return false;
      if (!positions.has(e.from) || !positions.has(e.to)) return false;
      return sevMatches(e.severity);
    });

    return {
      canvasW,
      canvasH,
      hosts,
      attackers,
      flaggedContainers,
      positions,
      sizes,
      visibleEdges,
    };
  }, [data, offsets, sevFilter, showAttackers, showContainers]);

  const handleNodePointerDown = (e: React.PointerEvent<SVGGElement>, id: string) => {
    e.stopPropagation();
    (e.currentTarget as SVGGElement).setPointerCapture(e.pointerId);
    dragRef.current = {
      id,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origOffset: offsets[id] ?? { x: 0, y: 0 },
      moved: false,
    };
  };

  const handleNodePointerMove = (e: React.PointerEvent<SVGGElement>, id: string) => {
    const drag = dragRef.current;
    if (!drag || drag.id !== id) return;
    const dx = (e.clientX - drag.startClientX) / zoom;
    const dy = (e.clientY - drag.startClientY) / zoom;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
      drag.moved = true;
    }
    setOffsets((prev) => ({
      ...prev,
      [id]: { x: drag.origOffset.x + dx, y: drag.origOffset.y + dy },
    }));
  };

  const handleNodePointerUp = (id: string) => {
    const drag = dragRef.current;
    if (!drag || drag.id !== id) return;
    dragRef.current = null;
    if (!drag.moved) {
      setSelectedNodeId(id);
    }
  };

  const connectedToHovered = useMemo(() => {
    if (!hoveredNode) return null;
    const set = new Set<string>([hoveredNode]);
    for (const e of layout.visibleEdges) {
      if (e.from === hoveredNode || e.to === hoveredNode) {
        set.add(e.from);
        set.add(e.to);
      }
    }
    return set;
  }, [hoveredNode, layout.visibleEdges]);

  const handleApprovePort = async (port: ListeningPortRecord) => {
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
          notes: `Approved from Topology Map`,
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

  // Resolve selected drawer target
  const selectedHost = selectedNodeId?.startsWith("host:")
    ? data?.hosts.find((h) => `host:${h.hostname}` === selectedNodeId) ?? null
    : null;
  const selectedAttacker = selectedNodeId?.startsWith("ip:")
    ? data?.attackers.find((a) => `ip:${a.ip}` === selectedNodeId) ?? null
    : null;
  const selectedContainerEntry = selectedNodeId?.startsWith("container:")
    ? layout.flaggedContainers.find((fc) => fc.id === selectedNodeId) ??
      (() => {
        for (const h of data?.hosts ?? []) {
          for (const c of h.containers) {
            if (`container:${h.hostname}:${c.container_id}` === selectedNodeId) {
              return { id: selectedNodeId, hostname: h.hostname, container: c };
            }
          }
        }
        return null;
      })()
    : null;

  const summary = data?.summary ?? {
    totalHosts: 0,
    degradedHosts: 0,
    activeAttackers: 0,
    exposedContainers: 0,
    totalAttackEdges: 0,
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Host Topology &amp; Attack Map
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Interactive network view connecting attacking IPs, monitored Linux hosts, and flagged Docker containers. Drag nodes to arrange or click any node to inspect details.
          </p>
        </div>
        <ExportMenu
          idPrefix="export-topology"
          filename="labwatch-topology-edges"
          rows={layout.visibleEdges}
          columns={[
            { key: "id", label: "Edge ID" },
            { key: "kind", label: "Kind" },
            { key: "from", label: "Source Node" },
            { key: "to", label: "Target Node" },
            { key: "severity", label: "Severity" },
            { key: "label", label: "Summary" },
            { key: "weight", label: "Weight" },
          ]}
        />
      </header>

      {error && (
        <div className="rounded-lg bg-red-500/10 px-4 py-2 text-xs text-red-300 ring-1 ring-inset ring-red-500/30">
          {error}
        </div>
      )}

      {/* Summary Strip */}
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {[
          { label: "Monitored Hosts", value: summary.totalHosts, tone: "text-zinc-100" },
          { label: "Degraded Hosts", value: summary.degradedHosts, tone: summary.degradedHosts > 0 ? "text-orange-400" : "text-emerald-400" },
          { label: "Attacking IPs (24h)", value: summary.activeAttackers, tone: "text-red-400" },
          { label: "Flagged Containers", value: summary.exposedContainers, tone: "text-amber-400" },
          { label: "Active Attack Paths", value: summary.totalAttackEdges, tone: "text-zinc-200" },
        ].map((stat) => (
          <div key={stat.label} className="panel-surface rounded-xl px-4 py-3">
            <div className="text-[11px] font-medium text-zinc-500">{stat.label}</div>
            <div className={`mt-1 text-2xl font-semibold tabular-nums ${stat.tone}`}>
              {data ? stat.value : "—"}
            </div>
          </div>
        ))}
      </section>

      {/* Canvas & Toolbar */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <button
              id="topo-toggle-attackers"
              type="button"
              onClick={() => setShowAttackers((v) => !v)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium ring-1 ring-inset transition-colors cursor-pointer ${
                showAttackers
                  ? "bg-red-500/15 text-red-300 ring-red-500/35"
                  : "bg-zinc-900 text-zinc-400 ring-zinc-800 hover:text-zinc-200"
              }`}
            >
              Attackers
            </button>
            <button
              id="topo-toggle-containers"
              type="button"
              onClick={() => setShowContainers((v) => !v)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium ring-1 ring-inset transition-colors cursor-pointer ${
                showContainers
                  ? "bg-amber-500/15 text-amber-300 ring-amber-500/35"
                  : "bg-zinc-900 text-zinc-400 ring-zinc-800 hover:text-zinc-200"
              }`}
            >
              Exposed Containers
            </button>
            <button
              id="topo-toggle-animate"
              type="button"
              onClick={() => setAnimateEdges((v) => !v)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium ring-1 ring-inset transition-colors cursor-pointer ${
                animateEdges
                  ? "bg-zinc-700 text-white ring-zinc-600"
                  : "bg-zinc-900 text-zinc-400 ring-zinc-800 hover:text-zinc-200"
              }`}
            >
              Animate Edges
            </button>

            <select
              id="topo-severity-filter"
              value={sevFilter}
              onChange={(e) =>
                setSevFilter(e.target.value as "All" | "Critical" | "High" | "Medium")
              }
              aria-label="Filter topology edges by severity"
              className="rounded-md bg-zinc-950 px-2 py-1 text-xs text-zinc-200 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical Only</option>
              <option value="High">High &amp; Critical</option>
              <option value="Medium">Medium+</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.1).toFixed(2))))}
              className="rounded-md bg-zinc-900 p-1.5 text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:bg-zinc-800 hover:text-white cursor-pointer"
              aria-label="Zoom out"
            >
              <Minus className="h-3.5 w-3.5" />
            </button>
            <span className="w-11 text-center font-mono text-[11px] tabular-nums text-zinc-400">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.1).toFixed(2))))}
              className="rounded-md bg-zinc-900 p-1.5 text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:bg-zinc-800 hover:text-white cursor-pointer"
              aria-label="Zoom in"
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setOffsets({});
              }}
              className="ml-1 inline-flex items-center gap-1 rounded-md bg-zinc-900 px-2 py-1 text-[11px] text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:bg-zinc-800 hover:text-white cursor-pointer"
              title="Reset zoom and node positions"
            >
              <RotateCcw className="h-3 w-3" />
              Reset
            </button>
          </div>
        </div>

        {/* SVG Graph Area */}
        <div className="relative overflow-auto bg-[#0b0c10] p-3">
          {/* Column Labels */}
          <div className="mb-2 flex items-center justify-between px-4 text-[10px] font-mono uppercase tracking-wider text-zinc-500">
            <span>External Attacking IPs</span>
            <span>Monitored Linux Hosts (LAN Core)</span>
            <span>Flagged Docker Containers</span>
          </div>

          <div
            className="mx-auto transition-transform duration-150 origin-top"
            style={{
              width: `${Math.round(layout.canvasW * zoom)}px`,
              maxWidth: "100%",
            }}
          >
            <svg
              id="topology-svg"
              viewBox={`0 0 ${layout.canvasW} ${layout.canvasH}`}
              className="w-full h-auto select-none"
              role="img"
              aria-label="LabWatch host topology and attack map"
            >
              {/* Subtle vertical LAN backbone connecting hosts */}
              {layout.hosts.length > 1 && (() => {
                const first = layout.positions.get(`host:${layout.hosts[0].hostname}`);
                const last = layout.positions.get(
                  `host:${layout.hosts[layout.hosts.length - 1].hostname}`
                );
                if (!first || !last) return null;
                return (
                  <line
                    x1={first.x}
                    y1={first.y}
                    x2={last.x}
                    y2={last.y}
                    stroke="#27272a"
                    strokeWidth={2}
                    strokeDasharray="4 4"
                  />
                );
              })()}

              {/* Edges */}
              {layout.visibleEdges.map((edge) => {
                const pFrom = layout.positions.get(edge.from);
                const pTo = layout.positions.get(edge.to);
                const sFrom = layout.sizes.get(edge.from);
                const sTo = layout.sizes.get(edge.to);
                if (!pFrom || !pTo || !sFrom || !sTo) return null;

                const x1 = pFrom.x + sFrom.w / 2;
                const y1 = pFrom.y;
                const x2 = pTo.x - sTo.w / 2;
                const y2 = pTo.y;
                const cx = (x1 + x2) / 2;
                const pathD = `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;

                const color = SEV_COLOR[edge.severity] ?? "#f59e0b";
                const isDimmed =
                  hoveredNode !== null &&
                  edge.from !== hoveredNode &&
                  edge.to !== hoveredNode;
                const strokeW = edge.kind === "attack" ? Math.min(3.5, 1.4 + edge.weight / 18) : 1.7;

                return (
                  <g
                    key={edge.id}
                    opacity={isDimmed ? 0.14 : 0.9}
                    style={{ transition: "opacity 150ms ease" }}
                  >
                    <path d={pathD} fill="none" stroke={color} strokeWidth={strokeW} opacity={0.28} />
                    <path
                      d={pathD}
                      fill="none"
                      stroke={color}
                      strokeWidth={strokeW}
                      className={animateEdges ? "topology-edge-animated" : ""}
                    />
                    {!isDimmed && (hoveredNode === edge.from || hoveredNode === edge.to || edge.weight >= 8) && (
                      <g transform={`translate(${(x1 + x2) / 2}, ${(y1 + y2) / 2})`}>
                        <rect
                          x={-34}
                          y={-9}
                          width={68}
                          height={18}
                          rx={5}
                          fill="#111216"
                          stroke={color}
                          strokeOpacity={0.55}
                          strokeWidth={1}
                        />
                        <text
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill="#e4e4e7"
                          fontSize={9}
                          fontFamily="var(--font-mono)"
                        >
                          {edge.label}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}

              {/* Attacker Nodes */}
              {layout.attackers.map((att) => {
                const id = `ip:${att.ip}`;
                const pos = layout.positions.get(id);
                if (!pos) return null;
                const stroke = SEV_COLOR[att.severity];
                const isSelected = selectedNodeId === id;
                const isDimmed = connectedToHovered !== null && !connectedToHovered.has(id);

                return (
                  <g
                    key={id}
                    id={`topo-node-ip-${att.ip.replace(/\./g, "-")}`}
                    transform={`translate(${pos.x - NODE_W_ATTACKER / 2}, ${pos.y - NODE_H_ATTACKER / 2})`}
                    opacity={isDimmed ? 0.25 : 1}
                    style={{ cursor: "grab", transition: "opacity 150ms ease" }}
                    onMouseEnter={() => setHoveredNode(id)}
                    onMouseLeave={() => setHoveredNode(null)}
                    onPointerDown={(e) => handleNodePointerDown(e, id)}
                    onPointerMove={(e) => handleNodePointerMove(e, id)}
                    onPointerUp={() => handleNodePointerUp(id)}
                  >
                    <rect
                      width={NODE_W_ATTACKER}
                      height={NODE_H_ATTACKER}
                      rx={10}
                      fill="#141114"
                      stroke={isSelected ? "#f4f4f5" : stroke}
                      strokeOpacity={isSelected ? 1 : 0.65}
                      strokeWidth={isSelected ? 2 : 1.25}
                    />
                    <circle cx={16} cy={20} r={4} fill={stroke} />
                    <text
                      x={27}
                      y={24}
                      fill="#f4f4f5"
                      fontSize={11.5}
                      fontWeight={600}
                      fontFamily="var(--font-mono)"
                    >
                      {att.ip}
                    </text>
                    <text
                      x={14}
                      y={43}
                      fill="#a1a1aa"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                    >
                      SSH {att.sshAttempts} · UFW {att.ufwBlocks}
                    </text>
                  </g>
                );
              })}

              {/* Host Nodes */}
              {layout.hosts.map((host) => {
                const id = `host:${host.hostname}`;
                const pos = layout.positions.get(id);
                if (!pos) return null;
                const statusColor =
                  host.status === "online"
                    ? "#10b981"
                    : host.status === "degraded"
                      ? "#f97316"
                      : "#ef4444";
                const isSelected = selectedNodeId === id;
                const isDimmed = connectedToHovered !== null && !connectedToHovered.has(id);

                return (
                  <g
                    key={id}
                    id={`topo-node-host-${host.hostname}`}
                    transform={`translate(${pos.x - NODE_W_HOST / 2}, ${pos.y - NODE_H_HOST / 2})`}
                    opacity={isDimmed ? 0.25 : 1}
                    style={{ cursor: "grab", transition: "opacity 150ms ease" }}
                    onMouseEnter={() => setHoveredNode(id)}
                    onMouseLeave={() => setHoveredNode(null)}
                    onPointerDown={(e) => handleNodePointerDown(e, id)}
                    onPointerMove={(e) => handleNodePointerMove(e, id)}
                    onPointerUp={() => handleNodePointerUp(id)}
                  >
                    <rect
                      width={NODE_W_HOST}
                      height={NODE_H_HOST}
                      rx={12}
                      fill="#13151b"
                      stroke={isSelected ? "#ffffff" : "#3f3f46"}
                      strokeWidth={isSelected ? 2 : 1.25}
                    />
                    <circle cx={16} cy={22} r={4.5} fill={statusColor} />
                    <text
                      x={28}
                      y={26}
                      fill="#ffffff"
                      fontSize={12.5}
                      fontWeight={600}
                      fontFamily="var(--font-mono)"
                    >
                      {host.hostname}
                    </text>
                    <text
                      x={16}
                      y={44}
                      fill="#a1a1aa"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                    >
                      {host.ip_address} · {host.status.toUpperCase()}
                    </text>
                    <text
                      x={16}
                      y={60}
                      fill={host.unexpectedPortsCount > 0 ? "#fca5a5" : "#71717a"}
                      fontSize={9.5}
                      fontFamily="var(--font-mono)"
                    >
                      {host.ports.length} ports ({host.unexpectedPortsCount} drift) · {host.containers.length} ctr
                    </text>
                  </g>
                );
              })}

              {/* Flagged Container Nodes */}
              {layout.flaggedContainers.map(({ id, container }) => {
                const pos = layout.positions.get(id);
                if (!pos) return null;
                const unhealthy = ["restarting", "exited", "dead"].includes(container.status);
                const stroke = container.privileged || container.status === "dead"
                  ? "#ef4444"
                  : unhealthy
                    ? "#f97316"
                    : "#f59e0b";
                const isSelected = selectedNodeId === id;
                const isDimmed = connectedToHovered !== null && !connectedToHovered.has(id);
                const shortName =
                  container.name.length > 18
                    ? container.name.slice(0, 17) + "…"
                    : container.name;

                return (
                  <g
                    key={id}
                    id={`topo-node-ctr-${container.name}`}
                    transform={`translate(${pos.x - NODE_W_CONTAINER / 2}, ${pos.y - NODE_H_CONTAINER / 2})`}
                    opacity={isDimmed ? 0.25 : 1}
                    style={{ cursor: "grab", transition: "opacity 150ms ease" }}
                    onMouseEnter={() => setHoveredNode(id)}
                    onMouseLeave={() => setHoveredNode(null)}
                    onPointerDown={(e) => handleNodePointerDown(e, id)}
                    onPointerMove={(e) => handleNodePointerMove(e, id)}
                    onPointerUp={() => handleNodePointerUp(id)}
                  >
                    <rect
                      width={NODE_W_CONTAINER}
                      height={NODE_H_CONTAINER}
                      rx={10}
                      fill="#12141a"
                      stroke={isSelected ? "#ffffff" : stroke}
                      strokeOpacity={isSelected ? 1 : 0.65}
                      strokeWidth={isSelected ? 2 : 1.25}
                    />
                    <circle cx={15} cy={20} r={4} fill={stroke} />
                    <text
                      x={25}
                      y={24}
                      fill="#f4f4f5"
                      fontSize={11}
                      fontWeight={600}
                      fontFamily="var(--font-mono)"
                    >
                      {shortName}
                    </text>
                    <text
                      x={14}
                      y={42}
                      fill="#a1a1aa"
                      fontSize={9.5}
                      fontFamily="var(--font-mono)"
                    >
                      {container.status}
                      {container.privileged ? " · PRIVILEGED" : container.exposed_all_interfaces ? " · 0.0.0.0" : ""}
                    </text>
                  </g>
                );
              })}

              {data && layout.hosts.length === 0 && (
                <text
                  x={layout.canvasW / 2}
                  y={layout.canvasH / 2}
                  textAnchor="middle"
                  fill="#71717a"
                  fontSize={13}
                >
                  No monitored hosts found. Ingest telemetry or turn on the simulator.
                </text>
              )}
            </svg>
          </div>
        </div>

        {/* Legend Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800/80 bg-zinc-950/50 px-4 py-2.5 text-[11px] text-zinc-400">
          <div className="flex flex-wrap items-center gap-4">
            {(["Critical", "High", "Medium", "Low", "Healthy"] as const).map((s) => (
              <span key={s} className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: SEV_COLOR[s] }} />
                {s}
              </span>
            ))}
          </div>
          <span className="inline-flex items-center gap-1 text-zinc-500">
            <Maximize2 className="h-3 w-3" />
            Click any node to open inspector drawer
          </span>
        </div>
      </section>

      {/* Slide-Over Detail Drawer */}
      {(selectedHost || selectedAttacker || selectedContainerEntry) && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/55"
          role="dialog"
          aria-modal="true"
          aria-label="Node inspector drawer"
          onClick={() => setSelectedNodeId(null)}
        >
          <aside
            id="topology-drawer"
            className="flex h-full w-full max-w-md flex-col border-l border-zinc-800 bg-[#0d0e12] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            {/* Drawer Header */}
            <div className="flex items-start justify-between gap-3 border-b border-zinc-800/80 p-5">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  {selectedHost && <Server className="h-4 w-4 text-emerald-400" />}
                  {selectedAttacker && <ShieldAlert className="h-4 w-4 text-red-400" />}
                  {selectedContainerEntry && <Container className="h-4 w-4 text-amber-400" />}
                  <span className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                    {selectedHost ? "Linux Host" : selectedAttacker ? "External Attacker IP" : "Docker Container"}
                  </span>
                </div>
                <h2 className="mt-1 truncate font-mono text-lg font-semibold text-white">
                  {selectedHost
                    ? selectedHost.hostname
                    : selectedAttacker
                      ? selectedAttacker.ip
                      : selectedContainerEntry?.container.name}
                </h2>
              </div>
              <button
                id="close-topology-drawer"
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="rounded-md p-1.5 text-zinc-400 hover:bg-zinc-800 hover:text-white cursor-pointer"
                aria-label="Close drawer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* Drawer Body */}
            <div className="flex-1 overflow-y-auto p-5 space-y-6 text-xs">
              {selectedHost && (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="rounded-lg bg-zinc-900/70 p-3 ring-1 ring-inset ring-zinc-800">
                      <div className="text-[10px] uppercase tracking-wider text-zinc-500">Status</div>
                      <div className="mt-1 font-mono font-medium uppercase text-zinc-100">
                        {selectedHost.status}
                      </div>
                    </div>
                    <div className="rounded-lg bg-zinc-900/70 p-3 ring-1 ring-inset ring-zinc-800">
                      <div className="text-[10px] uppercase tracking-wider text-zinc-500">IP Address</div>
                      <div className="mt-1 font-mono tabular-nums text-zinc-100">
                        {selectedHost.ip_address}
                      </div>
                    </div>
                    <div className="col-span-2 rounded-lg bg-zinc-900/70 p-3 ring-1 ring-inset ring-zinc-800">
                      <div className="text-[10px] uppercase tracking-wider text-zinc-500">OS / Heartbeat</div>
                      <div className="mt-1 flex items-center justify-between gap-2 text-zinc-200">
                        <span className="truncate">{selectedHost.os_info}</span>
                        <span className="shrink-0 font-mono text-[11px] text-zinc-400">
                          {formatRelativeTime(selectedHost.last_seen)}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    <Link
                      href={`/ssh?host=${encodeURIComponent(selectedHost.hostname)}`}
                      className="inline-flex items-center gap-1 rounded-md bg-zinc-800 px-2.5 py-1.5 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700"
                    >
                      SSH Logs <ExternalLink className="h-3 w-3" />
                    </Link>
                    <Link
                      href={`/firewall?host=${encodeURIComponent(selectedHost.hostname)}`}
                      className="inline-flex items-center gap-1 rounded-md bg-zinc-800 px-2.5 py-1.5 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700"
                    >
                      UFW Logs <ExternalLink className="h-3 w-3" />
                    </Link>
                    <Link
                      href={`/infrastructure?host=${encodeURIComponent(selectedHost.hostname)}`}
                      className="inline-flex items-center gap-1 rounded-md bg-zinc-800 px-2.5 py-1.5 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700"
                    >
                      Containers &amp; Ports <ExternalLink className="h-3 w-3" />
                    </Link>
                  </div>

                  <div>
                    <h3 className="mb-2 text-xs font-semibold text-zinc-200">
                      Open Ports ({selectedHost.ports.length})
                    </h3>
                    <div className="divide-y divide-zinc-800/70 rounded-lg border border-zinc-800/80 bg-zinc-950/50">
                      {selectedHost.ports.map((p) => (
                        <div
                          key={`${p.protocol}-${p.bind_address}-${p.port}`}
                          className="flex items-center justify-between gap-2 px-3 py-2"
                        >
                          <div className="min-w-0">
                            <div className="font-mono text-[11px] text-zinc-100">
                              {p.port}/{p.protocol}{" "}
                              <span className="text-zinc-500">({p.process_name})</span>
                            </div>
                            <div className="font-mono text-[10px] text-zinc-500">
                              {p.bind_address} · {p.service_name}
                            </div>
                          </div>
                          {p.expected ? (
                            <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-400">
                              <Check className="h-3 w-3" /> Expected
                            </span>
                          ) : (
                            <button
                              type="button"
                              disabled={busyPortKey === `${p.hostname}:${p.port}:${p.protocol}`}
                              onClick={() => void handleApprovePort(p)}
                              className="inline-flex items-center gap-1 rounded bg-red-500/15 px-2 py-0.5 text-[10px] font-medium text-red-300 ring-1 ring-inset ring-red-500/30 hover:bg-emerald-500/20 hover:text-emerald-300 hover:ring-emerald-500/35 cursor-pointer"
                            >
                              <AlertTriangle className="h-3 w-3" /> Approve
                            </button>
                          )}
                        </div>
                      ))}
                      {selectedHost.ports.length === 0 && (
                        <div className="px-3 py-4 text-center text-zinc-500">No open ports reported.</div>
                      )}
                    </div>
                  </div>

                  <div>
                    <h3 className="mb-2 text-xs font-semibold text-zinc-200">
                      Recent Alerts ({selectedHost.recentAlerts.length})
                    </h3>
                    <ul className="space-y-2">
                      {selectedHost.recentAlerts.slice(0, 8).map((ev) => (
                        <li
                          key={ev.id}
                          className="rounded-lg bg-zinc-900/60 p-3 ring-1 ring-inset ring-zinc-800/90"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5">
                              <CategoryBadge category={ev.category} />
                              <SeverityBadge severity={ev.severity} />
                            </div>
                            <StatusBadge status={ev.status} />
                          </div>
                          <div className="mt-1.5 text-zinc-200">{ev.summary}</div>
                          <div className="mt-1 font-mono text-[10px] text-zinc-500">
                            {formatTimestamp(ev.timestamp)}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                </>
              )}

              {selectedAttacker && (
                <>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="rounded-lg bg-zinc-900/70 p-3 ring-1 ring-inset ring-zinc-800">
                      <div className="text-[10px] text-zinc-500">SSH Fails</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-red-400">
                        {selectedAttacker.sshAttempts}
                      </div>
                    </div>
                    <div className="rounded-lg bg-zinc-900/70 p-3 ring-1 ring-inset ring-zinc-800">
                      <div className="text-[10px] text-zinc-500">UFW Drops</div>
                      <div className="mt-1 font-mono text-lg font-semibold text-amber-400">
                        {selectedAttacker.ufwBlocks}
                      </div>
                    </div>
                    <div className="rounded-lg bg-zinc-900/70 p-3 ring-1 ring-inset ring-zinc-800">
                      <div className="text-[10px] text-zinc-500">Severity</div>
                      <div className="mt-1.5">
                        <SeverityBadge severity={selectedAttacker.severity} />
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {(() => {
                      const ufwCmd = buildUfwDenyCommand(selectedAttacker.ip);
                      const f2bCmd = buildFail2BanCommand(selectedAttacker.ip);
                      return (
                        <>
                          {ufwCmd && (
                            <CopyCommandButton
                              command={ufwCmd}
                              label="Copy UFW Deny"
                              variant="danger"
                            />
                          )}
                          {f2bCmd && (
                            <CopyCommandButton
                              command={f2bCmd}
                              label="Copy Fail2Ban"
                              variant="subtle"
                            />
                          )}
                        </>
                      );
                    })()}
                    <Link
                      href={`/ssh?search=${encodeURIComponent(selectedAttacker.ip)}`}
                      className="inline-flex items-center gap-1 rounded-md bg-zinc-800 px-2.5 py-1 text-[11px] font-medium text-zinc-200 hover:bg-zinc-700"
                    >
                      Inspect <ExternalLink className="h-3 w-3" />
                    </Link>
                  </div>

                  <div>
                    <h3 className="mb-2 text-xs font-semibold text-zinc-200">
                      Targeted Hosts
                    </h3>
                    <div className="space-y-1.5">
                      {selectedAttacker.targetedHosts.map((th) => (
                        <button
                          key={th.hostname}
                          type="button"
                          onClick={() => setSelectedNodeId(`host:${th.hostname}`)}
                          className="flex w-full items-center justify-between rounded-lg bg-zinc-900/70 px-3 py-2 text-left ring-1 ring-inset ring-zinc-800 hover:bg-zinc-800 cursor-pointer"
                        >
                          <div>
                            <div className="font-mono text-zinc-100">{th.hostname}</div>
                            <div className="font-mono text-[10px] text-zinc-500">
                              {th.categories.join(", ")} · {formatRelativeTime(th.lastSeen)}
                            </div>
                          </div>
                          <span className="font-mono font-semibold text-red-300">
                            {th.hits} hits
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <h4 className="mb-1.5 text-[11px] font-semibold text-zinc-300">
                        Probed Users
                      </h4>
                      <div className="flex flex-wrap gap-1">
                        {selectedAttacker.targetedUsers.map((u) => (
                          <span key={u} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-zinc-200">
                            {u}
                          </span>
                        ))}
                        {selectedAttacker.targetedUsers.length === 0 && (
                          <span className="text-zinc-500">—</span>
                        )}
                      </div>
                    </div>
                    <div>
                      <h4 className="mb-1.5 text-[11px] font-semibold text-zinc-300">
                        Targeted Ports
                      </h4>
                      <div className="flex flex-wrap gap-1">
                        {selectedAttacker.targetedPorts.map((pt) => (
                          <span key={pt} className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                            {pt}
                          </span>
                        ))}
                        {selectedAttacker.targetedPorts.length === 0 && (
                          <span className="text-zinc-500">—</span>
                        )}
                      </div>
                    </div>
                  </div>
                </>
              )}

              {selectedContainerEntry && (
                <>
                  <div className="space-y-3">
                    <div className="flex items-center gap-2">
                      <ContainerStatusBadge status={selectedContainerEntry.container.status} />
                      {selectedContainerEntry.container.privileged && (
                        <span className="inline-flex items-center gap-1 rounded-md bg-red-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-300 ring-1 ring-inset ring-red-500/35">
                          <ShieldAlert className="h-3 w-3" /> PRIVILEGED
                        </span>
                      )}
                      {selectedContainerEntry.container.exposed_all_interfaces && (
                        <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-300 ring-1 ring-inset ring-amber-500/30">
                          <Globe className="h-3 w-3" /> 0.0.0.0
                        </span>
                      )}
                    </div>

                    <div className="rounded-lg bg-zinc-900/70 p-3 ring-1 ring-inset ring-zinc-800 space-y-1.5">
                      <div className="flex justify-between">
                        <span className="text-zinc-500">Host</span>
                        <span className="font-mono text-zinc-100">{selectedContainerEntry.hostname}</span>
                      </div>
                      <div className="flex justify-between gap-2">
                        <span className="text-zinc-500">Image</span>
                        <span className="truncate font-mono text-zinc-200">{selectedContainerEntry.container.image}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-zinc-500">Uptime</span>
                        <span className="font-mono text-zinc-200">
                          {selectedContainerEntry.container.status === "running"
                            ? formatUptime(selectedContainerEntry.container.uptime_seconds)
                            : selectedContainerEntry.container.state_detail}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-zinc-500">CPU / RAM</span>
                        <span className="font-mono text-zinc-200">
                          {selectedContainerEntry.container.cpu_percent.toFixed(1)}% ·{" "}
                          {Math.round(selectedContainerEntry.container.mem_usage_mb)}/
                          {Math.round(selectedContainerEntry.container.mem_limit_mb)} MB
                        </span>
                      </div>
                    </div>

                    <div>
                      <h3 className="mb-1.5 text-xs font-semibold text-zinc-200">Port Mappings</h3>
                      <div className="flex flex-wrap gap-1.5">
                        {selectedContainerEntry.container.ports.map((pm) => (
                          <span
                            key={pm}
                            className={`rounded px-2 py-0.5 font-mono text-[11px] ring-1 ring-inset ${
                              pm.startsWith("0.0.0.0:") || pm.startsWith(":::")
                                ? "bg-amber-500/15 text-amber-300 ring-amber-500/30"
                                : "bg-zinc-900 text-zinc-300 ring-zinc-700"
                            }`}
                          >
                            {pm}
                          </span>
                        ))}
                        {selectedContainerEntry.container.ports.length === 0 && (
                          <span className="text-zinc-500">No published ports</span>
                        )}
                      </div>
                    </div>

                    <Link
                      href={`/infrastructure?host=${encodeURIComponent(selectedContainerEntry.hostname)}`}
                      className="inline-flex items-center gap-1.5 rounded-md bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-zinc-700"
                    >
                      <Network className="h-3.5 w-3.5" />
                      Open in Docker &amp; Ports
                    </Link>
                  </div>
                </>
              )}
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
