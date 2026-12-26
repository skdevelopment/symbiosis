import { useState } from "react";
import { Cpu, KeyRound, Lock, Server, Cloud, Terminal, CheckCircle2 } from "lucide-react";
import type {
  ProviderKind,
  ProvidersResponse,
  System1DeciderTier,
  UpdateProvidersRequest,
} from "../types";

interface ProvidersPanelProps {
  config: ProvidersResponse;
  onSaveProviders: (update: UpdateProvidersRequest) => Promise<void>;
  isLight: boolean;
}

const DECIDER_TIERS: {
  id: System1DeciderTier;
  name: string;
  locality: "Cloud" | "Local";
  detail: string;
  latency: string;
}[] = [
  {
    id: "gemini_decision2",
    name: "Gemini Decision 2",
    locality: "Cloud",
    detail: "0 output tokens · noul/choice/score",
    latency: "18–85 ms",
  },
  {
    id: "open_ai_luna",
    name: "OpenAI Luna",
    locality: "Cloud",
    detail: "Direct logprob decision head",
    latency: "22–95 ms",
  },
  {
    id: "jev",
    name: "Jev",
    locality: "Cloud",
    detail: "Low-latency binary/multi-choice scorer",
    latency: "15–70 ms",
  },
  {
    id: "local_nemotron8b",
    name: "Local Nemotron 8B",
    locality: "Local",
    detail: "max_tokens=1 · top_logprobs=20 · think=false",
    latency: "12–55 ms",
  },
  {
    id: "ollama_logprobs",
    name: "Ollama Logprobs",
    locality: "Local",
    detail: "Zero-egress local logprob classification",
    latency: "14–65 ms",
  },
];

export function ProvidersPanel({
  config,
  onSaveProviders,
  isLight,
}: ProvidersPanelProps) {
  const [filter, setFilter] = useState<"all" | "cloud" | "local">("all");
  const [keyDrafts, setKeyDrafts] = useState<Partial<Record<ProviderKind, string>>>({});
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";
  const inputCls = isLight
    ? "bg-white/70 border-slate-900/15 text-slate-900"
    : "bg-black/25 border-white/15 text-zinc-100";

  const flashNotice = (msg: string) => {
    setSavedNotice(msg);
    window.setTimeout(() => setSavedNotice(null), 2400);
  };

  const applyUpdate = async (update: UpdateProvidersRequest, msg: string) => {
    await onSaveProviders(update);
    flashNotice(msg);
  };

  const visibleProviders = config.providers.filter((item) => {
    if (filter === "cloud") return !item.profile.is_local;
    if (filter === "local") return item.profile.is_local;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">
            Providers &amp; System-1 Decision Models
          </h2>
          <p className={`text-sm ${muted}`}>
            Configure BYOK APIs, local OpenAI-compatible servers, opt-in sandboxed CLI bridges,
            and zero-output-token System-1 Deciders. Secret keys are write-only and never returned
            by the broker API.
          </p>
        </div>
        {savedNotice && (
          <span
            className="flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
              color: "var(--lg-accent)",
            }}
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            {savedNotice}
          </span>
        )}
      </div>

      {/* System-1 Decision Model Selector */}
      <div className={`rounded-2xl border p-4 space-y-4 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Cpu className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
            System-1 Decision Model Tier
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={config.bias_cancellation_enabled}
                onChange={(e) =>
                  void applyUpdate(
                    { bias_cancellation_enabled: e.target.checked },
                    "Updated bias-cancellation policy"
                  )
                }
                className="accent-[var(--lg-accent)]"
              />
              <span>Forward+Reversed Bias Cancellation</span>
            </label>
            <span className={`font-mono ${muted}`}>
              Fail-Closed Cap: {config.decider_timeout_ms} ms
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          {DECIDER_TIERS.map((tier) => {
            const active = config.active_decider === tier.id;
            return (
              <button
                key={tier.id}
                type="button"
                onClick={() =>
                  void applyUpdate({ active_decider: tier.id }, `Decider set to ${tier.name}`)
                }
                className="lg-glass flex flex-col justify-between rounded-xl p-3 text-left transition"
                style={
                  active
                    ? {
                        borderColor: "var(--lg-accent)",
                        boxShadow: "0 0 0 1px var(--lg-accent)",
                      }
                    : undefined
                }
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-xs font-semibold">{tier.name}</span>
                  </div>
                  <p className={`text-[11px] leading-snug ${muted}`}>{tier.detail}</p>
                </div>
                <div className="mt-2 flex items-center justify-between text-[10px]">
                  <span style={{ color: "var(--lg-accent)" }} className="font-mono font-medium">
                    {tier.latency}
                  </span>
                  <span className={muted}>{tier.locality}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* BYOK Cloud & Local Servers */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
            Planner &amp; Grounder Backends
          </div>
          <div className="flex items-center gap-1 rounded-full border border-current/10 p-1 text-xs">
            {(["all", "cloud", "local"] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className="rounded-full px-3 py-1 capitalize font-medium transition"
                style={
                  filter === tab
                    ? {
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                        color: "var(--lg-accent)",
                      }
                    : undefined
                }
              >
                {tab === "all" ? "All" : tab === "cloud" ? "BYOK Cloud" : "Local Servers"}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {visibleProviders.map((item) => {
            const isActivePlanner = config.active_planner === item.profile.kind;
            const draft = keyDrafts[item.profile.kind] ?? "";
            return (
              <div
                key={item.profile.kind}
                className={`rounded-xl border p-4 space-y-3 ${cardBg}`}
                style={isActivePlanner ? { borderColor: "var(--lg-accent)" } : undefined}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      {item.profile.is_local ? (
                        <Server className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
                      ) : (
                        <Cloud className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
                      )}
                      <span className="text-sm font-semibold">{item.profile.display_name}</span>
                      {item.profile.zero_data_retention && (
                        <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-400">
                          ZDR
                        </span>
                      )}
                    </div>
                    <div className={`text-[11px] font-mono mt-0.5 ${muted}`}>
                      {item.profile.default_model} · {item.profile.base_url}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() =>
                      void applyUpdate(
                        { active_planner: item.profile.kind },
                        `Active planner: ${item.profile.display_name}`
                      )
                    }
                    className="rounded-full border border-current/15 px-2.5 py-1 text-[11px] font-medium transition"
                    style={
                      isActivePlanner
                        ? {
                            backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                            borderColor: "var(--lg-accent)",
                            color: "var(--lg-accent)",
                          }
                        : undefined
                    }
                  >
                    {isActivePlanner ? "Active Planner" : "Select"}
                  </button>
                </div>

                {!item.profile.is_local && (
                  <div className="flex items-center gap-2">
                    <div className="relative flex-1">
                      <KeyRound className="h-3.5 w-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 opacity-50" />
                      <input
                        type="password"
                        value={draft}
                        onChange={(e) =>
                          setKeyDrafts((prev) => ({
                            ...prev,
                            [item.profile.kind]: e.target.value,
                          }))
                        }
                        placeholder={
                          item.api_key_configured
                            ? "Key vaulted (enter new key to rotate)"
                            : "Enter write-only BYOK API key..."
                        }
                        className={`w-full rounded-lg border pl-8 pr-2.5 py-1.5 text-xs outline-none ${inputCls}`}
                      />
                    </div>
                    <button
                      type="button"
                      disabled={!draft.trim()}
                      onClick={async () => {
                        const secret = draft.trim();
                        if (!secret) return;
                        setKeyDrafts((prev) => ({ ...prev, [item.profile.kind]: "" }));
                        await applyUpdate(
                          {
                            provider_updates: [
                              { kind: item.profile.kind, api_key: secret, enabled: true },
                            ],
                          },
                          `Vaulted key for ${item.profile.display_name}`
                        );
                      }}
                      className="rounded-lg border border-current/15 px-3 py-1.5 text-xs font-medium disabled:opacity-40"
                      style={{ color: "var(--lg-accent)" }}
                    >
                      Vault
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Opt-In Sandboxed CLI Bridge */}
      <div className={`rounded-2xl border p-4 flex flex-col justify-between gap-3 sm:flex-row sm:items-center ${cardBg}`}>
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Terminal className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
            Opt-In Sandboxed CLI Subscription Bridge ({config.cli_bridge.binary} app-server)
          </div>
          <p className={`text-xs ${muted}`}>
            Stripped env allowlist · built-in tools &amp; MCP disabled · instant process kill on
            any tool-invocation attempt.
          </p>
        </div>

        <button
          type="button"
          onClick={() =>
            void applyUpdate(
              { cli_bridge_enabled: !config.cli_bridge.enabled },
              config.cli_bridge.enabled ? "CLI bridge disabled" : "Sandboxed CLI bridge enabled"
            )
          }
          className="flex items-center gap-1.5 self-start rounded-full border border-current/15 px-3.5 py-1.5 text-xs font-medium sm:self-center"
          style={
            config.cli_bridge.enabled
              ? {
                  backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                  borderColor: "var(--lg-accent)",
                  color: "var(--lg-accent)",
                }
              : undefined
          }
        >
          <Lock className="h-3.5 w-3.5" />
          {config.cli_bridge.enabled ? "Enabled (Sandboxed)" : "Disabled (Opt-In)"}
        </button>
      </div>
    </div>
  );
}
