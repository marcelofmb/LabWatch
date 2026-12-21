"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Database,
  KeyRound,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type {
  ApiKeyRecord,
  HostRecord,
  PortBaselineRecord,
  RetentionRunRecord,
} from "@/lib/types";
import { formatRelativeTime, formatTimestamp } from "@/lib/format";
import { useSimulator } from "./SimulatorContext";
import { CopyCommandButton } from "./CopyCommandButton";
import { ExportMenu } from "./ExportMenu";

interface SettingsResponse {
  retention: {
    retentionDays: number;
    autoEnabled: boolean;
    lastRun: string;
    history: RetentionRunRecord[];
    storageStats: {
      dbSizeBytes: number;
      securityEventsCount: number;
      sshEventsCount: number;
      ufwEventsCount: number;
      webhookDeliveriesCount: number;
      oldestEventAt: string | null;
    };
  };
  portBaselines: Array<PortBaselineRecord & { service_name: string }>;
  hosts: HostRecord[];
  apiAuth: {
    envKeyConfigured: boolean;
    requireApiKey: boolean;
    keys: ApiKeyRecord[];
  };
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SettingsClient() {
  const { tickCount, triggerRefresh } = useSimulator();
  const [data, setData] = useState<SettingsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: "emerald" | "red"; text: string } | null>(null);

  const [retentionDays, setRetentionDays] = useState(30);
  const [autoEnabled, setAutoEnabled] = useState(true);
  const [requireApiKey, setRequireApiKey] = useState(false);
  const [savingRetention, setSavingRetention] = useState(false);
  const [purging, setPurging] = useState(false);

  const [baselineSearch, setBaselineSearch] = useState("");
  const [baselineForm, setBaselineForm] = useState({
    hostname: "",
    port: "",
    protocol: "tcp",
    process_name: "",
    notes: "",
  });

  const [newKeyName, setNewKeyName] = useState("");
  const [generatedKey, setGeneratedKey] = useState<string | null>(null);
  const [creatingKey, setCreatingKey] = useState(false);

  const fetchSettings = useCallback(async () => {
    try {
      const res = await fetch("/api/settings", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as SettingsResponse;
      setData(json);
      setRetentionDays(json.retention.retentionDays);
      setAutoEnabled(json.retention.autoEnabled);
      setRequireApiKey(json.apiAuth.requireApiKey);
      if (json.hosts.length > 0) {
        setBaselineForm((prev) => (prev.hostname ? prev : { ...prev, hostname: json.hosts[0].hostname }));
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load settings");
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fetchSettings();
    }, 0);
    return () => window.clearTimeout(timer);
  }, [fetchSettings, tickCount]);

  const showNotice = (tone: "emerald" | "red", text: string) => {
    setNotice({ tone, text });
    window.setTimeout(() => setNotice(null), 5000);
  };

  const handleSaveRetention = async () => {
    setSavingRetention(true);
    try {
      const res = await fetch("/api/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ retentionDays, autoEnabled }),
      });
      if (res.ok) {
        showNotice("emerald", `Retention policy saved (${retentionDays} days).`);
        await fetchSettings();
      } else {
        const j = (await res.json()) as { error?: string };
        showNotice("red", j.error || "Failed to save policy");
      }
    } finally {
      setSavingRetention(false);
    }
  };

  const handleRunPurge = async () => {
    setPurging(true);
    try {
      const res = await fetch("/api/settings/retention/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ retentionDays }),
      });
      const j = (await res.json()) as { run?: RetentionRunRecord; error?: string };
      if (res.ok && j.run) {
        const total =
          j.run.deleted_security_events +
          j.run.deleted_ssh_events +
          j.run.deleted_ufw_events +
          j.run.deleted_webhook_deliveries;
        showNotice(
          "emerald",
          `Purge complete (${j.run.retention_days}d window) — removed ${total} expired rows.`
        );
        await fetchSettings();
        triggerRefresh();
      } else {
        showNotice("red", j.error || "Purge failed");
      }
    } finally {
      setPurging(false);
    }
  };

  const handleToggleRequireApiKey = async () => {
    const next = !requireApiKey;
    const res = await fetch("/api/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ requireApiKey: next }),
    });
    if (res.ok) {
      setRequireApiKey(next);
      showNotice(
        "emerald",
        next
          ? "POST /api/ingest now requires a valid X-API-Key header."
          : "API key enforcement disabled (env LABWATCH_API_KEY still applies if set)."
      );
      await fetchSettings();
    }
  };

  const handleAddBaseline = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch("/api/ports/baseline", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hostname: baselineForm.hostname,
        port: Number(baselineForm.port),
        protocol: baselineForm.protocol,
        process_name: baselineForm.process_name,
        notes: baselineForm.notes || "Approved via Settings",
      }),
    });
    const j = (await res.json()) as { error?: string };
    if (!res.ok) {
      showNotice("red", j.error || "Failed to add baseline");
      return;
    }
    setBaselineForm((prev) => ({ ...prev, port: "", process_name: "", notes: "" }));
    showNotice("emerald", "Port baseline added.");
    await fetchSettings();
    triggerRefresh();
  };

  const handleRevokeBaseline = async (id: number) => {
    const res = await fetch("/api/ports/baseline", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    });
    if (res.ok) {
      showNotice("emerald", "Port baseline revoked.");
      await fetchSettings();
      triggerRefresh();
    }
  };

  const handleGenerateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyName.trim()) return;
    setCreatingKey(true);
    try {
      const res = await fetch("/api/settings/api-keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: newKeyName.trim() }),
      });
      const j = (await res.json()) as { apiKey?: string; error?: string };
      if (res.ok && j.apiKey) {
        setGeneratedKey(j.apiKey);
        setNewKeyName("");
        showNotice("emerald", "New API key generated. Copy it now — it will not be shown again.");
        await fetchSettings();
      } else {
        showNotice("red", j.error || "Failed to generate API key");
      }
    } finally {
      setCreatingKey(false);
    }
  };

  const handleRevokeKey = async (id: number) => {
    const res = await fetch("/api/settings/api-keys", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    });
    if (res.ok) {
      showNotice("emerald", "API key revoked.");
      await fetchSettings();
    }
  };

  const filteredBaselines = (data?.portBaselines ?? []).filter((b) => {
    const q = baselineSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      b.hostname.toLowerCase().includes(q) ||
      String(b.port).includes(q) ||
      b.process_name.toLowerCase().includes(q) ||
      b.notes.toLowerCase().includes(q)
    );
  });

  const stats = data?.retention.storageStats;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Settings &amp; Administration
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Manage SQLite log retention policies, approved listening port baselines, and ingestion API keys.
        </p>
      </header>

      {notice && (
        <div
          className={`rounded-lg px-4 py-2.5 text-xs ring-1 ring-inset ${
            notice.tone === "emerald"
              ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30"
              : "bg-red-500/10 text-red-300 ring-red-500/30"
          }`}
        >
          {notice.text}
        </div>
      )}
      {error && (
        <div className="rounded-lg bg-red-500/10 px-4 py-2 text-xs text-red-300 ring-1 ring-inset ring-red-500/30">
          {error}
        </div>
      )}

      {/* 1. Log Retention & Storage */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 p-5">
          <div className="flex items-center gap-2.5">
            <Database className="h-4 w-4 text-blue-400" />
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Log Retention &amp; Storage</h2>
              <p className="text-xs text-zinc-400">
                Auto-purge security, SSH, UFW, and delivery records older than your configured window.
              </p>
            </div>
          </div>
          {stats && (
            <span className="font-mono text-xs text-zinc-400">
              SQLite: <strong className="text-zinc-100">{formatBytes(stats.dbSizeBytes)}</strong>
            </span>
          )}
        </div>

        <div className="p-5 space-y-5">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              { label: "Security Events", val: stats?.securityEventsCount },
              { label: "SSH Events", val: stats?.sshEventsCount },
              { label: "UFW Events", val: stats?.ufwEventsCount },
              { label: "Delivery Logs", val: stats?.webhookDeliveriesCount },
            ].map((item) => (
              <div key={item.label} className="rounded-lg bg-zinc-950/60 p-3 ring-1 ring-inset ring-zinc-800">
                <div className="text-[11px] text-zinc-500">{item.label}</div>
                <div className="mt-1 font-mono text-xl font-semibold tabular-nums text-zinc-100">
                  {item.val !== undefined ? item.val.toLocaleString() : "—"}
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-end justify-between gap-4 rounded-lg bg-zinc-950/40 p-4 ring-1 ring-inset ring-zinc-800/80">
            <div className="space-y-2">
              <label htmlFor="retention-days-input" className="block text-xs font-medium text-zinc-300">
                Retain logs for (days)
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  id="retention-days-input"
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(Math.max(1, Number(e.target.value)))}
                  className="w-24 rounded-lg bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-700"
                />
                {[7, 14, 30, 90, 365].map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setRetentionDays(d)}
                    className={`rounded-md px-2 py-1 font-mono text-[11px] cursor-pointer ${
                      retentionDays === d
                        ? "bg-zinc-700 text-white"
                        : "bg-zinc-900 text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:text-zinc-200"
                    }`}
                  >
                    {d}d
                  </button>
                ))}
              </div>
              <label className="mt-2 inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoEnabled}
                  onChange={(e) => setAutoEnabled(e.target.checked)}
                  className="rounded border-zinc-700 bg-zinc-950"
                />
                Enable automatic scheduled purge (every 6h during ingestion)
              </label>
            </div>

            <div className="flex items-center gap-2">
              <button
                id="save-retention-btn"
                type="button"
                disabled={savingRetention}
                onClick={() => void handleSaveRetention()}
                className="rounded-lg bg-zinc-800 px-3 py-2 text-xs font-medium text-white ring-1 ring-inset ring-zinc-700 hover:bg-zinc-700 cursor-pointer disabled:opacity-60"
              >
                {savingRetention ? "Saving..." : "Save Policy"}
              </button>
              <button
                id="run-purge-btn"
                type="button"
                disabled={purging}
                onClick={() => void handleRunPurge()}
                className="rounded-lg bg-amber-500/15 px-3 py-2 text-xs font-medium text-amber-300 ring-1 ring-inset ring-amber-500/35 hover:bg-amber-500/25 cursor-pointer disabled:opacity-60"
              >
                {purging ? "Purging..." : "Run Purge Now"}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-zinc-800/80">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-4 py-2">Ran At</th>
                  <th className="px-3 py-2">Window</th>
                  <th className="px-3 py-2">Trigger</th>
                  <th className="px-3 py-2">Security</th>
                  <th className="px-3 py-2">SSH</th>
                  <th className="px-3 py-2">UFW</th>
                  <th className="px-4 py-2 text-right">Deliveries</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60 font-mono text-[11px]">
                {data?.retention.history.map((run) => (
                  <tr key={run.id}>
                    <td className="px-4 py-2 text-zinc-300 whitespace-nowrap">
                      {formatTimestamp(run.ran_at)}
                    </td>
                    <td className="px-3 py-2 text-zinc-400">{run.retention_days}d</td>
                    <td className="px-3 py-2 capitalize text-zinc-400">{run.trigger_source}</td>
                    <td className="px-3 py-2 tabular-nums text-zinc-200">{run.deleted_security_events}</td>
                    <td className="px-3 py-2 tabular-nums text-zinc-200">{run.deleted_ssh_events}</td>
                    <td className="px-3 py-2 tabular-nums text-zinc-200">{run.deleted_ufw_events}</td>
                    <td className="px-4 py-2 text-right tabular-nums text-zinc-200">
                      {run.deleted_webhook_deliveries}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* 2. Approved Port Baselines */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 p-5">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Approved Port Baselines</h2>
              <p className="text-xs text-zinc-400">
                Listening sockets matching these rules are marked Expected and excluded from drift alerts.
              </p>
            </div>
          </div>
          <ExportMenu
            idPrefix="export-baselines"
            filename="labwatch-port-baselines"
            rows={filteredBaselines}
            columns={[
              { key: "hostname", label: "Host" },
              { key: "port", label: "Port" },
              { key: "protocol", label: "Protocol" },
              { key: "service_name", label: "Service" },
              { key: "process_name", label: "Process" },
              { key: "notes", label: "Notes" },
              { key: "approved_at", label: "Approved At" },
            ]}
          />
        </div>

        <form
          onSubmit={handleAddBaseline}
          className="grid grid-cols-1 gap-2.5 border-b border-zinc-800/80 bg-zinc-950/50 p-5 sm:grid-cols-2 lg:grid-cols-6"
        >
          <select
            value={baselineForm.hostname}
            onChange={(e) => setBaselineForm((p) => ({ ...p, hostname: e.target.value }))}
            className="rounded-lg bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
          >
            {data?.hosts.map((h) => (
              <option key={h.hostname} value={h.hostname}>
                {h.hostname}
              </option>
            ))}
          </select>
          <input
            required
            type="number"
            min={1}
            max={65535}
            value={baselineForm.port}
            onChange={(e) => setBaselineForm((p) => ({ ...p, port: e.target.value }))}
            placeholder="Port (e.g., 8443)"
            className="rounded-lg bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
          />
          <select
            value={baselineForm.protocol}
            onChange={(e) => setBaselineForm((p) => ({ ...p, protocol: e.target.value }))}
            className="rounded-lg bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
          >
            <option value="tcp">tcp</option>
            <option value="udp">udp</option>
          </select>
          <input
            value={baselineForm.process_name}
            onChange={(e) => setBaselineForm((p) => ({ ...p, process_name: e.target.value }))}
            placeholder="Process (e.g., nginx)"
            className="rounded-lg bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
          />
          <input
            value={baselineForm.notes}
            onChange={(e) => setBaselineForm((p) => ({ ...p, notes: e.target.value }))}
            placeholder="Notes"
            className="rounded-lg bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
          />
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1 rounded-lg bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-300 ring-1 ring-inset ring-emerald-500/35 hover:bg-emerald-500/25 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Baseline
          </button>
        </form>

        <div className="border-b border-zinc-800/80 px-5 py-3">
          <div className="relative max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="search"
              value={baselineSearch}
              onChange={(e) => setBaselineSearch(e.target.value)}
              placeholder="Filter baselines..."
              className="w-full rounded-lg bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-5 py-2.5">Host</th>
                <th className="px-3 py-2.5">Port</th>
                <th className="px-3 py-2.5">Process</th>
                <th className="px-3 py-2.5">Notes</th>
                <th className="px-5 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {filteredBaselines.map((b) => (
                <tr key={b.id} className="hover:bg-zinc-900/40">
                  <td className="px-5 py-2.5 font-mono text-zinc-200">{b.hostname}</td>
                  <td className="px-3 py-2.5 font-mono text-zinc-100 whitespace-nowrap">
                    {b.port}/{b.protocol}{" "}
                    <span className="font-sans text-zinc-500">({b.service_name})</span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-zinc-400">{b.process_name || "—"}</td>
                  <td className="px-3 py-2.5 text-zinc-400 max-w-sm truncate">{b.notes}</td>
                  <td className="px-5 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => void handleRevokeBaseline(b.id)}
                      className="inline-flex items-center gap-1 rounded-md bg-zinc-900 px-2 py-1 text-[11px] text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:bg-red-500/15 hover:text-red-300 cursor-pointer"
                    >
                      <Trash2 className="h-3 w-3" />
                      Revoke
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. Ingestion API Keys */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 p-5">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-4 w-4 text-amber-400" />
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Ingestion API Keys</h2>
              <p className="text-xs text-zinc-400">
                Manage <code className="font-mono text-zinc-300">X-API-Key</code> tokens accepted by <code className="font-mono text-zinc-300">POST /api/ingest</code>. Keys are stored as SHA-256 digests.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className={`rounded-md px-2 py-1 font-mono text-[10px] ring-1 ring-inset ${
              data?.apiAuth.envKeyConfigured
                ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30"
                : "bg-zinc-900 text-zinc-400 ring-zinc-700"
            }`}>
              ENV: {data?.apiAuth.envKeyConfigured ? "CONFIGURED" : "UNSET"}
            </span>
            <button
              id="toggle-require-api-key"
              type="button"
              onClick={() => void handleToggleRequireApiKey()}
              className={`rounded-md px-2.5 py-1 text-xs font-medium ring-1 ring-inset cursor-pointer ${
                requireApiKey
                  ? "bg-amber-500/15 text-amber-300 ring-amber-500/35"
                  : "bg-zinc-900 text-zinc-400 ring-zinc-700 hover:text-zinc-200"
              }`}
            >
              Require X-API-Key: {requireApiKey ? "ON" : "OFF"}
            </button>
          </div>
        </div>

        <div className="p-5 space-y-4">
          <form onSubmit={handleGenerateKey} className="flex flex-wrap items-center gap-2.5">
            <input
              required
              id="api-key-name-input"
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              placeholder="Key label (e.g., Proxmox Collector)"
              className="min-w-[240px] flex-1 max-w-sm rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            />
            <button
              id="generate-api-key-btn"
              type="submit"
              disabled={creatingKey}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 px-3 py-2 text-xs font-medium text-emerald-300 ring-1 ring-inset ring-emerald-500/35 hover:bg-emerald-500/25 cursor-pointer disabled:opacity-60"
            >
              <Plus className="h-3.5 w-3.5" />
              {creatingKey ? "Generating..." : "Generate API Key"}
            </button>
          </form>

          {generatedKey && (
            <div
              id="generated-key-banner"
              className="rounded-lg bg-emerald-500/10 p-4 ring-1 ring-inset ring-emerald-500/35 space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-emerald-300">
                  Copy your new API key now — it will not be displayed again:
                </span>
                <CopyCommandButton command={generatedKey} label="Copy Key" variant="subtle" />
              </div>
              <div className="overflow-x-auto rounded bg-zinc-950 px-3 py-2 font-mono text-xs text-emerald-200 ring-1 ring-inset ring-emerald-500/25">
                {generatedKey}
              </div>
            </div>
          )}

          <div className="overflow-x-auto rounded-lg border border-zinc-800/80">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] uppercase tracking-wider text-zinc-500">
                <tr>
                  <th className="px-4 py-2.5">Label</th>
                  <th className="px-3 py-2.5">Prefix</th>
                  <th className="px-3 py-2.5">Created</th>
                  <th className="px-3 py-2.5">Last Used</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {data?.apiAuth.keys.map((k) => (
                  <tr key={k.id} className={k.revoked ? "opacity-55" : ""}>
                    <td className="px-4 py-2.5 font-medium text-zinc-100">{k.name}</td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-300">
                      {k.key_prefix}…
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-500">
                      {formatRelativeTime(k.created_at)}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-zinc-400">
                      {k.last_used_at ? formatRelativeTime(k.last_used_at) : "never"}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`rounded-md px-2 py-0.5 text-[10px] font-medium ring-1 ring-inset ${
                          k.revoked
                            ? "bg-red-500/10 text-red-300 ring-red-500/25"
                            : "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30"
                        }`}
                      >
                        {k.revoked ? "Revoked" : "Active"}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {!k.revoked ? (
                        <button
                          id={`revoke-key-${k.id}`}
                          type="button"
                          onClick={() => void handleRevokeKey(k.id)}
                          className="rounded-md bg-zinc-900 px-2 py-1 text-[11px] text-zinc-400 ring-1 ring-inset ring-zinc-800 hover:bg-red-500/15 hover:text-red-300 cursor-pointer"
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="text-zinc-600">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}
