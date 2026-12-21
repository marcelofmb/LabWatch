"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  BellRing,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Plus,
  Search,
  Send,
  ShieldCheck,
  Trash2,
  Webhook,
  Zap,
} from "lucide-react";
import type {
  DetectionRuleRecord,
  RuleType,
  Severity,
  WebhookDeliveryRecord,
  WebhookProvider,
  WebhookPublicRecord,
} from "@/lib/types";
import { formatRelativeTime, formatTimestamp } from "@/lib/format";
import { useSimulator } from "./SimulatorContext";
import { SeverityBadge } from "./Badges";
import { ExportMenu } from "./ExportMenu";

interface RulesResponse {
  rules: DetectionRuleRecord[];
  webhooks: WebhookPublicRecord[];
  deliveries: WebhookDeliveryRecord[];
  summary: {
    activeRules: number;
    totalRules: number;
    totalTriggers: number;
    configuredWebhooks: number;
    enabledWebhooks: number;
    totalDeliveries: number;
    successRate: number;
  };
}

const RULE_TYPE_LABELS: Record<RuleType, string> = {
  ssh_threshold: "SSH Failure Threshold",
  ufw_threshold: "UFW Drop Threshold",
  unexpected_port: "Unexpected Open Port",
  container_restart_loop: "Container Restart Loop",
};

function formatCondition(rule: DetectionRuleRecord): string {
  if (rule.rule_type === "ssh_threshold") {
    return `>= ${rule.threshold} SSH fails / IP in ${rule.window_minutes}m`;
  }
  if (rule.rule_type === "ufw_threshold") {
    return `>= ${rule.threshold} UFW blocks / IP in ${rule.window_minutes}m`;
  }
  if (rule.rule_type === "unexpected_port") {
    return `>= ${rule.threshold} unbaselined port${rule.threshold > 1 ? "s" : ""}`;
  }
  return `>= ${rule.threshold} unhealthy / restart in ${rule.window_minutes}m`;
}

export function RulesClient() {
  const { tickCount, triggerRefresh } = useSimulator();
  const [data, setData] = useState<RulesResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ tone: "emerald" | "amber" | "red"; text: string } | null>(null);

  // Filters for delivery logs
  const [deliveryStatus, setDeliveryStatus] = useState("All");
  const [deliveryProvider, setDeliveryProvider] = useState("All");
  const [deliverySearch, setDeliverySearch] = useState("");
  const [expandedDeliveryId, setExpandedDeliveryId] = useState<number | null>(null);

  // Forms
  const [showRuleForm, setShowRuleForm] = useState(false);
  const [showWebhookForm, setShowWebhookForm] = useState(false);
  const [evaluating, setEvaluating] = useState(false);
  const [testingId, setTestingId] = useState<number | null>(null);

  const [ruleForm, setRuleForm] = useState({
    name: "",
    description: "",
    rule_type: "ssh_threshold" as RuleType,
    threshold: 5,
    window_minutes: 2,
    severity: "Critical" as Severity,
    cooldown_minutes: 10,
    webhook_id: "",
  });

  const [webhookForm, setWebhookForm] = useState({
    name: "",
    provider: "discord" as WebhookProvider,
    url: "",
    secret_header: "",
  });

  const fetchData = useCallback(async () => {
    const params = new URLSearchParams();
    if (deliveryStatus !== "All") params.set("status", deliveryStatus);
    if (deliveryProvider !== "All") params.set("provider", deliveryProvider);
    if (deliverySearch.trim()) params.set("search", deliverySearch.trim());

    try {
      const res = await fetch(`/api/rules?${params.toString()}`, { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as RulesResponse;
      setData(json);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load rules");
    }
  }, [deliveryStatus, deliveryProvider, deliverySearch]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void fetchData();
    }, deliverySearch ? 180 : 0);
    return () => window.clearTimeout(timer);
  }, [fetchData, tickCount, deliverySearch]);

  const showNotice = (tone: "emerald" | "amber" | "red", text: string) => {
    setBanner({ tone, text });
    window.setTimeout(() => setBanner(null), 5000);
  };

  const handleEvaluateNow = async () => {
    setEvaluating(true);
    try {
      const res = await fetch("/api/rules/evaluate", { method: "POST" });
      const json = (await res.json()) as {
        evaluated: number;
        triggered: Array<{ ruleName: string }>;
      };
      if (res.ok) {
        showNotice(
          json.triggered.length > 0 ? "amber" : "emerald",
          `Evaluated ${json.evaluated} active rules — ${json.triggered.length} triggered.`
        );
        await fetchData();
        triggerRefresh();
      }
    } finally {
      setEvaluating(false);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...ruleForm,
        webhook_id: ruleForm.webhook_id ? Number(ruleForm.webhook_id) : null,
      }),
    });
    const json = (await res.json()) as { error?: string };
    if (!res.ok) {
      showNotice("red", json.error || "Failed to create rule");
      return;
    }
    setRuleForm({
      name: "",
      description: "",
      rule_type: "ssh_threshold",
      threshold: 5,
      window_minutes: 2,
      severity: "Critical",
      cooldown_minutes: 10,
      webhook_id: "",
    });
    setShowRuleForm(false);
    showNotice("emerald", "Detection rule created.");
    await fetchData();
  };

  const handleToggleRule = async (rule: DetectionRuleRecord) => {
    const res = await fetch(`/api/rules/${rule.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: !rule.enabled }),
    });
    if (res.ok) await fetchData();
  };

  const handleDeleteRule = async (id: number) => {
    const res = await fetch(`/api/rules/${id}`, { method: "DELETE" });
    if (res.ok) {
      showNotice("emerald", "Detection rule deleted.");
      await fetchData();
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch("/api/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(webhookForm),
    });
    const json = (await res.json()) as { error?: string };
    if (!res.ok) {
      showNotice("red", json.error || "Failed to create webhook");
      return;
    }
    setWebhookForm({ name: "", provider: "discord", url: "", secret_header: "" });
    setShowWebhookForm(false);
    showNotice("emerald", "Webhook integration added.");
    await fetchData();
  };

  const handleToggleWebhook = async (wh: WebhookPublicRecord) => {
    const res = await fetch(`/api/webhooks/${wh.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: !wh.enabled }),
    });
    if (res.ok) await fetchData();
  };

  const handleDeleteWebhook = async (id: number) => {
    const res = await fetch(`/api/webhooks/${id}`, { method: "DELETE" });
    if (res.ok) {
      showNotice("emerald", "Webhook deleted.");
      await fetchData();
    }
  };

  const handleSendTestAlert = async (wh: WebhookPublicRecord) => {
    setTestingId(wh.id);
    try {
      const res = await fetch("/api/webhooks/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ webhookId: wh.id }),
      });
      const json = (await res.json()) as {
        delivery?: WebhookDeliveryRecord;
        error?: string;
      };
      if (res.ok && json.delivery) {
        const tone = json.delivery.status === "failed" ? "red" : "emerald";
        showNotice(
          tone,
          `Test alert to ${wh.name}: ${json.delivery.status.toUpperCase()} (${json.delivery.http_status ?? "ERR"})`
        );
        await fetchData();
      } else {
        showNotice("red", json.error || "Test alert failed");
      }
    } finally {
      setTestingId(null);
    }
  };

  const summary = data?.summary ?? {
    activeRules: 0,
    totalRules: 0,
    totalTriggers: 0,
    configuredWebhooks: 0,
    enabledWebhooks: 0,
    totalDeliveries: 0,
    successRate: 100,
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-white">
            Detection Rules &amp; Alerting
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Configure threshold rules, unexpected port drift triggers, container restart alerts, and Discord/Slack/JSON webhooks with persistent delivery logs.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            id="evaluate-rules-btn"
            type="button"
            disabled={evaluating}
            onClick={() => void handleEvaluateNow()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-500/15 px-3 py-1.5 text-xs font-medium text-amber-300 ring-1 ring-inset ring-amber-500/35 hover:bg-amber-500/25 cursor-pointer disabled:opacity-60"
          >
            <Zap className="h-3.5 w-3.5" />
            {evaluating ? "Evaluating..." : "Evaluate Rules Now"}
          </button>
        </div>
      </header>

      {banner && (
        <div
          className={`rounded-lg px-4 py-2.5 text-xs ring-1 ring-inset ${
            banner.tone === "emerald"
              ? "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30"
              : banner.tone === "amber"
                ? "bg-amber-500/10 text-amber-300 ring-amber-500/30"
                : "bg-red-500/10 text-red-300 ring-red-500/30"
          }`}
        >
          {banner.text}
        </div>
      )}
      {error && (
        <div className="rounded-lg bg-red-500/10 px-4 py-2 text-xs text-red-300 ring-1 ring-inset ring-red-500/30">
          {error}
        </div>
      )}

      {/* KPIs */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Active Rules</span>
            <BellRing className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-white">
            {data ? `${summary.activeRules} / ${summary.totalRules}` : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Evaluated on ingest &amp; manual run</div>
        </div>
        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Total Triggers</span>
            <Zap className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-amber-400">
            {data ? summary.totalTriggers : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">Cumulative rule firings</div>
        </div>
        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Webhooks</span>
            <Webhook className="h-4 w-4 text-blue-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-zinc-100">
            {data ? summary.configuredWebhooks : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            {summary.enabledWebhooks} enabled for live dispatch
          </div>
        </div>
        <div className="panel-surface rounded-xl p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-zinc-400">Delivery Success</span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3 text-3xl font-semibold tabular-nums text-emerald-400">
            {data ? `${summary.successRate}%` : "—"}
          </div>
          <div className="mt-1 text-[11px] text-zinc-500">
            {summary.totalDeliveries} logged attempts
          </div>
        </div>
      </section>

      {/* Detection Rules Panel */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 p-5">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">Detection Rules</h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Threshold alerts for SSH bursts, UFW floods, unexpected open ports, and Docker restart loops.
            </p>
          </div>
          <button
            id="toggle-new-rule-form"
            type="button"
            onClick={() => setShowRuleForm((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-100 ring-1 ring-inset ring-zinc-700 hover:bg-zinc-700 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            New Rule
          </button>
        </div>

        {showRuleForm && (
          <form
            onSubmit={handleCreateRule}
            className="grid grid-cols-1 gap-3 border-b border-zinc-800/80 bg-zinc-950/60 p-5 sm:grid-cols-2 lg:grid-cols-4"
          >
            <input
              required
              id="rule-name-input"
              value={ruleForm.name}
              onChange={(e) => setRuleForm((p) => ({ ...p, name: e.target.value }))}
              placeholder="Rule name (e.g., Strict SSH Burst)"
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800 focus:outline-none focus:ring-zinc-600 lg:col-span-2"
            />
            <select
              value={ruleForm.rule_type}
              onChange={(e) => setRuleForm((p) => ({ ...p, rule_type: e.target.value as RuleType }))}
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            >
              <option value="ssh_threshold">SSH Failure Threshold</option>
              <option value="ufw_threshold">UFW Drop Threshold</option>
              <option value="unexpected_port">Unexpected Open Port</option>
              <option value="container_restart_loop">Container Restart Loop</option>
            </select>
            <select
              value={ruleForm.severity}
              onChange={(e) => setRuleForm((p) => ({ ...p, severity: e.target.value as Severity }))}
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            >
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <input
              type="number"
              min={1}
              value={ruleForm.threshold}
              onChange={(e) => setRuleForm((p) => ({ ...p, threshold: Number(e.target.value) }))}
              placeholder="Threshold"
              aria-label="Threshold"
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            />
            <input
              type="number"
              min={1}
              value={ruleForm.window_minutes}
              onChange={(e) => setRuleForm((p) => ({ ...p, window_minutes: Number(e.target.value) }))}
              placeholder="Window (minutes)"
              aria-label="Window minutes"
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            />
            <select
              value={ruleForm.webhook_id}
              onChange={(e) => setRuleForm((p) => ({ ...p, webhook_id: e.target.value }))}
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            >
              <option value="">All enabled webhooks</option>
              {data?.webhooks.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.name}
                </option>
              ))}
            </select>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowRuleForm(false)}
                className="rounded-lg px-3 py-2 text-xs text-zinc-400 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                id="create-rule-submit"
                type="submit"
                className="rounded-lg bg-emerald-500/20 px-3 py-2 text-xs font-medium text-emerald-300 ring-1 ring-inset ring-emerald-500/40 hover:bg-emerald-500/30 cursor-pointer"
              >
                Save Rule
              </button>
            </div>
            <input
              value={ruleForm.description}
              onChange={(e) => setRuleForm((p) => ({ ...p, description: e.target.value }))}
              placeholder="Optional description"
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800 sm:col-span-2 lg:col-span-4"
            />
          </form>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="px-5 py-2.5">Rule</th>
                <th className="px-3 py-2.5">Condition</th>
                <th className="px-3 py-2.5">Severity</th>
                <th className="px-3 py-2.5">Triggers</th>
                <th className="px-3 py-2.5">State</th>
                <th className="px-5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {data?.rules.map((rule) => (
                <tr key={rule.id} className="hover:bg-zinc-900/50">
                  <td className="px-5 py-3">
                    <div className="font-medium text-zinc-100">{rule.name}</div>
                    <div className="mt-0.5 text-[11px] text-zinc-500 max-w-md truncate">
                      {rule.description || RULE_TYPE_LABELS[rule.rule_type]}
                    </div>
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] text-zinc-300 whitespace-nowrap">
                    {formatCondition(rule)}
                  </td>
                  <td className="px-3 py-3 whitespace-nowrap">
                    <SeverityBadge severity={rule.severity} />
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px] tabular-nums text-zinc-300 whitespace-nowrap">
                    {rule.trigger_count}
                    <div className="text-[10px] text-zinc-500">
                      {rule.last_triggered_at ? formatRelativeTime(rule.last_triggered_at) : "never"}
                    </div>
                  </td>
                  <td className="px-3 py-3 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => void handleToggleRule(rule)}
                      className={`rounded-md px-2.5 py-1 text-[11px] font-medium ring-1 ring-inset cursor-pointer ${
                        rule.enabled
                          ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/35"
                          : "bg-zinc-900 text-zinc-400 ring-zinc-700"
                      }`}
                    >
                      {rule.enabled ? "Enabled" : "Disabled"}
                    </button>
                  </td>
                  <td className="px-5 py-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => void handleDeleteRule(rule.id)}
                      className="inline-flex items-center gap-1 rounded-md p-1.5 text-zinc-500 hover:bg-red-500/15 hover:text-red-300 cursor-pointer"
                      aria-label={`Delete rule ${rule.name}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Webhook Integrations Panel */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/80 p-5">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">
              Webhook Integrations
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Discord embeds, Slack Block Kit, or generic JSON endpoints. Sample placeholder URLs log simulated deliveries safely until replaced.
            </p>
          </div>
          <button
            id="toggle-new-webhook-form"
            type="button"
            onClick={() => setShowWebhookForm((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-medium text-zinc-100 ring-1 ring-inset ring-zinc-700 hover:bg-zinc-700 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Webhook
          </button>
        </div>

        {showWebhookForm && (
          <form
            onSubmit={handleCreateWebhook}
            className="grid grid-cols-1 gap-3 border-b border-zinc-800/80 bg-zinc-950/60 p-5 sm:grid-cols-2 lg:grid-cols-4"
          >
            <input
              required
              id="webhook-name-input"
              value={webhookForm.name}
              onChange={(e) => setWebhookForm((p) => ({ ...p, name: e.target.value }))}
              placeholder="Name (e.g., Ops Discord)"
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            />
            <select
              value={webhookForm.provider}
              onChange={(e) => setWebhookForm((p) => ({ ...p, provider: e.target.value as WebhookProvider }))}
              className="rounded-lg bg-zinc-950 px-3 py-2 text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800"
            >
              <option value="discord">Discord</option>
              <option value="slack">Slack</option>
              <option value="generic">Generic JSON</option>
            </select>
            <input
              required
              type="url"
              id="webhook-url-input"
              value={webhookForm.url}
              onChange={(e) => setWebhookForm((p) => ({ ...p, url: e.target.value }))}
              placeholder="https://discord.com/api/webhooks/..."
              className="rounded-lg bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800 lg:col-span-2"
            />
            <input
              value={webhookForm.secret_header}
              onChange={(e) => setWebhookForm((p) => ({ ...p, secret_header: e.target.value }))}
              placeholder="Optional secret header (e.g., X-Token: abc)"
              className="rounded-lg bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 ring-1 ring-inset ring-zinc-800 sm:col-span-2 lg:col-span-3"
            />
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowWebhookForm(false)}
                className="rounded-lg px-3 py-2 text-xs text-zinc-400 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-lg bg-emerald-500/20 px-3 py-2 text-xs font-medium text-emerald-300 ring-1 ring-inset ring-emerald-500/40 hover:bg-emerald-500/30 cursor-pointer"
              >
                Save Webhook
              </button>
            </div>
          </form>
        )}

        <div className="divide-y divide-zinc-800/60">
          {data?.webhooks.map((wh) => (
            <div
              key={wh.id}
              className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 hover:bg-zinc-900/40"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-zinc-100 text-sm">{wh.name}</span>
                  <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-blue-300 ring-1 ring-inset ring-zinc-700">
                    {wh.provider}
                  </span>
                  {wh.has_secret_header && (
                    <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300 ring-1 ring-inset ring-emerald-500/30">
                      auth header set
                    </span>
                  )}
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-zinc-500">
                  {wh.url_masked}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  id={`test-webhook-${wh.id}`}
                  type="button"
                  disabled={testingId === wh.id}
                  onClick={() => void handleSendTestAlert(wh)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-500/15 px-2.5 py-1 text-xs font-medium text-blue-300 ring-1 ring-inset ring-blue-500/35 hover:bg-blue-500/25 cursor-pointer disabled:opacity-60"
                >
                  <Send className="h-3 w-3" />
                  {testingId === wh.id ? "Sending..." : "Send Test Alert"}
                </button>
                <button
                  type="button"
                  onClick={() => void handleToggleWebhook(wh)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium ring-1 ring-inset cursor-pointer ${
                    wh.enabled
                      ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/35"
                      : "bg-zinc-900 text-zinc-400 ring-zinc-700"
                  }`}
                >
                  {wh.enabled ? "Enabled" : "Disabled"}
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteWebhook(wh.id)}
                  className="rounded-md p-1.5 text-zinc-500 hover:bg-red-500/15 hover:text-red-300 cursor-pointer"
                  aria-label={`Delete webhook ${wh.name}`}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Delivery Logs Panel */}
      <section className="panel-surface rounded-xl overflow-hidden">
        <div className="border-b border-zinc-800/80 p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Webhook Delivery Logs
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Full audit log stored in SQLite. Click any row to inspect JSON payload and HTTP response.
              </p>
            </div>
            <ExportMenu
              idPrefix="export-deliveries"
              filename="labwatch-webhook-deliveries"
              rows={data?.deliveries ?? []}
              columns={[
                { key: "created_at", label: "Timestamp" },
                { key: "webhook_name", label: "Webhook" },
                { key: "provider", label: "Provider" },
                { key: "rule_name", label: "Rule" },
                { key: "event_summary", label: "Summary" },
                { key: "severity", label: "Severity" },
                { key: "status", label: "Status" },
                { key: "http_status", label: "HTTP Status" },
                { key: "response_body", label: "Response" },
              ]}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1 rounded-lg bg-zinc-900/90 p-0.5 ring-1 ring-inset ring-zinc-800">
              {["All", "delivered", "simulated", "failed"].map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setDeliveryStatus(s)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize cursor-pointer ${
                    deliveryStatus === s
                      ? "bg-zinc-700 text-white"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  {s}
                </button>
              ))}
            </div>
            <select
              value={deliveryProvider}
              onChange={(e) => setDeliveryProvider(e.target.value)}
              className="rounded-lg bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 ring-1 ring-inset ring-zinc-800"
            >
              <option value="All">All Providers</option>
              <option value="discord">Discord</option>
              <option value="slack">Slack</option>
              <option value="generic">Generic</option>
            </select>
            <div className="relative min-w-[200px] flex-1 max-w-xs">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
              <input
                type="search"
                value={deliverySearch}
                onChange={(e) => setDeliverySearch(e.target.value)}
                placeholder="Search deliveries..."
                className="w-full rounded-lg bg-zinc-950 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 ring-1 ring-inset ring-zinc-800"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-zinc-800/80 bg-zinc-950/60 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
              <tr>
                <th className="w-8 px-3 py-2.5" />
                <th className="px-3 py-2.5 whitespace-nowrap">Timestamp</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Webhook</th>
                <th className="px-3 py-2.5">Alert Summary</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Severity</th>
                <th className="px-4 py-2.5 text-right whitespace-nowrap">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {data?.deliveries.map((d) => {
                const expanded = expandedDeliveryId === d.id;
                const badgeCls =
                  d.status === "delivered"
                    ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30"
                    : d.status === "simulated"
                      ? "bg-blue-500/15 text-blue-300 ring-blue-500/30"
                      : "bg-red-500/15 text-red-300 ring-red-500/30";
                return (
                  <React.Fragment key={d.id}>
                    <tr
                      onClick={() => setExpandedDeliveryId(expanded ? null : d.id)}
                      className="cursor-pointer hover:bg-zinc-900/50"
                    >
                      <td className="px-3 py-3 text-zinc-500">
                        {expanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                      </td>
                      <td className="px-3 py-3 font-mono text-[11px] tabular-nums text-zinc-400 whitespace-nowrap">
                        {formatTimestamp(d.created_at)}
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <div className="font-medium text-zinc-200">{d.webhook_name}</div>
                        <div className="font-mono text-[10px] uppercase text-zinc-500">
                          {d.provider}
                          {d.is_test ? " · TEST" : ""}
                        </div>
                      </td>
                      <td className="px-3 py-3 text-zinc-200 max-w-md truncate">
                        {d.event_summary}
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <SeverityBadge severity={d.severity} />
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-mono text-[11px] ring-1 ring-inset ${badgeCls}`}>
                          {d.status === "delivered" && <CheckCircle2 className="h-3 w-3" />}
                          {d.status} {d.http_status ? `· ${d.http_status}` : ""}
                        </span>
                      </td>
                    </tr>
                    {expanded && (
                      <tr className="bg-zinc-950/80">
                        <td colSpan={6} className="px-8 py-3 space-y-2">
                          <div>
                            <div className="text-[10px] uppercase tracking-wider text-zinc-500">Response Body</div>
                            <pre className="mt-1 overflow-x-auto rounded bg-zinc-900 p-2 font-mono text-[11px] text-zinc-300">
                              {d.response_body || "—"}
                            </pre>
                          </div>
                          <div>
                            <div className="text-[10px] uppercase tracking-wider text-zinc-500">Payload JSON</div>
                            <pre className="mt-1 max-h-48 overflow-auto rounded bg-zinc-900 p-2 font-mono text-[11px] text-zinc-300">
                              {d.payload_json}
                            </pre>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
              {data && data.deliveries.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-10 text-center text-xs text-zinc-500">
                    No webhook delivery logs match your filters.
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
