"use client";

import { useState, useSyncExternalStore } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { HourlyTrafficPoint } from "@/lib/types";

interface ThreatActivityChartProps {
  data: HourlyTrafficPoint[];
}

interface TooltipPayloadItem {
  name?: string;
  value?: number;
  color?: string;
}

function CustomTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TooltipPayloadItem[];
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const total = payload.reduce((acc, item) => acc + (item.value ?? 0), 0);
  return (
    <div className="rounded-lg border border-zinc-700/80 bg-[#121318] px-3 py-2.5 text-xs shadow-xl">
      <div className="mb-1.5 font-mono text-[11px] text-zinc-400">{label} UTC</div>
      <div className="space-y-1">
        {payload.map((entry) => (
          <div key={entry.name} className="flex items-center justify-between gap-5">
            <span className="flex items-center gap-1.5 text-zinc-300">
              <span
                className="h-2 w-2 rounded-sm"
                style={{ backgroundColor: entry.color }}
              />
              {entry.name}
            </span>
            <span className="font-mono font-medium tabular-nums text-zinc-100">
              {entry.value ?? 0}
            </span>
          </div>
        ))}
      </div>
      <div className="mt-1.5 flex items-center justify-between border-t border-zinc-800 pt-1.5 font-medium">
        <span className="text-zinc-400">Total</span>
        <span className="font-mono tabular-nums text-white">{total}</span>
      </div>
    </div>
  );
}

const emptySubscribe = () => () => {};

export function ThreatActivityChart({ data }: ThreatActivityChartProps) {
  const mounted = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false
  );
  const [mode, setMode] = useState<"bar" | "area">("bar");

  return (
    <section className="panel-surface rounded-xl p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">
            24-Hour Threat Activity
          </h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            Hourly SSH brute-force attempts and UFW dropped packets (UTC)
          </p>
        </div>

        <div className="flex items-center gap-4">
          <div className="hidden items-center gap-3 text-[11px] text-zinc-400 sm:flex">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-red-500" />
              SSH Brute Force
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" />
              UFW Drops
            </span>
          </div>

          <div
            className="inline-flex rounded-lg bg-zinc-900 p-0.5 ring-1 ring-inset ring-zinc-800"
            role="group"
            aria-label="Chart display mode"
          >
            <button
              id="chart-mode-bar"
              type="button"
              onClick={() => setMode("bar")}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                mode === "bar"
                  ? "bg-zinc-700 text-white"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Stacked Bar
            </button>
            <button
              id="chart-mode-area"
              type="button"
              onClick={() => setMode("area")}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                mode === "area"
                  ? "bg-zinc-700 text-white"
                  : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Area
            </button>
          </div>
        </div>
      </div>

      <div className="h-72 w-full min-w-0">
        {mounted ? (
          <ResponsiveContainer width="100%" height="100%">
            {mode === "bar" ? (
              <BarChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid
                  stroke="#27272a"
                  strokeDasharray="3 3"
                  vertical={false}
                />
                <XAxis
                  dataKey="label"
                  tick={{ fill: "#71717a", fontSize: 11 }}
                  axisLine={{ stroke: "#27272a" }}
                  tickLine={false}
                  interval={2}
                />
                <YAxis
                  tick={{ fill: "#71717a", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip
                  content={<CustomTooltip />}
                  cursor={{ fill: "rgba(63,63,70,0.22)" }}
                />
                <Bar
                  dataKey="sshFailed"
                  name="SSH Brute Force"
                  stackId="threats"
                  fill="#ef4444"
                  radius={[0, 0, 2, 2]}
                />
                <Bar
                  dataKey="ufwBlocked"
                  name="UFW Drops"
                  stackId="threats"
                  fill="#f59e0b"
                  radius={[3, 3, 0, 0]}
                />
              </BarChart>
            ) : (
              <AreaChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="sshAreaGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="ufwAreaGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.32} />
                    <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  stroke="#27272a"
                  strokeDasharray="3 3"
                  vertical={false}
                />
                <XAxis
                  dataKey="label"
                  tick={{ fill: "#71717a", fontSize: 11 }}
                  axisLine={{ stroke: "#27272a" }}
                  tickLine={false}
                  interval={2}
                />
                <YAxis
                  tick={{ fill: "#71717a", fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip content={<CustomTooltip />} />
                <Area
                  type="monotone"
                  dataKey="sshFailed"
                  name="SSH Brute Force"
                  stackId="threats"
                  stroke="#ef4444"
                  strokeWidth={2}
                  fill="url(#sshAreaGrad)"
                />
                <Area
                  type="monotone"
                  dataKey="ufwBlocked"
                  name="UFW Drops"
                  stackId="threats"
                  stroke="#f59e0b"
                  strokeWidth={2}
                  fill="url(#ufwAreaGrad)"
                />
              </AreaChart>
            )}
          </ResponsiveContainer>
        ) : (
          <div className="flex h-full items-center justify-center text-xs text-zinc-500">
            Loading chart...
          </div>
        )}
      </div>
    </section>
  );
}
