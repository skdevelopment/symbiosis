import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Cpu,
  KeyRound,
  RefreshCw,
  Server,
  ShieldCheck,
  Sparkles,
  UserCheck,
} from "lucide-react";
import type {
  DetectedProviderAccount,
  ProviderAccountKind,
  ProviderAccountsReport,
  ProviderKind,
  ProvidersResponse,
  SaveSecretResponse,
  System1DeciderTier,
  UpdateProvidersRequest,
} from "../types";

export function formatSavedSecretBadge(masked: string): string {
  return `Saved ${masked}`;
}

/** Formats an honest storage notice reflecting the real broker secret-store tier. */
export function formatSecretStorageNotice(
  displayName: string,
  resp: SaveSecretResponse
): { kind: "ok" | "warn"; text: string } {
  if (resp.storage === "os_keychain") {
    return {
      kind: "ok",
      text: `${displayName}: ${formatSavedSecretBadge(resp.masked)} in OS Keychain`,
    };
  }
  if (resp.storage === "preview_ephemeral_memory") {
    return {
      kind: "warn",
      text: `${displayName}: ${formatSavedSecretBadge(resp.masked)} in preview memory only (start symbiosis up to save in OS Keychain)`,
    };
  }
  return {
    kind: "warn",
    text: `${displayName}: ${formatSavedSecretBadge(resp.masked)} in session RAM only (${resp.storage}) — will not persist after broker restart`,
  };
}

export function canActivateAccount(
  account: DetectedProviderAccount,
  tosChecked: boolean
): boolean {
  if (!account.detected) return false;
  if (account.requires_tos_opt_in) {
    return account.tos_accepted || tosChecked;
  }
  return true;
}

interface ProvidersPanelProps {
  config: ProvidersResponse;
  accounts: ProviderAccountsReport;
  savedSecrets: Record<string, string>;
  onSelectAccount: (accountId: ProviderAccountKind, tosOptIn?: boolean) => Promise<void>;
  onSelectLocalModel: (backend: ProviderKind, baseUrl: string, model: string) => Promise<void>;
  onRefreshAccounts: () => Promise<void>;
  onSaveSecret: (provider: string, secret: string) => Promise<SaveSecretResponse>;
  onSaveProviders: (update: UpdateProvidersRequest) => Promise<void>;
  isLight: boolean;
}

const BYOK_PROVIDERS: {
  id: ProviderKind;
  name: string;
  placeholder: string;
  hint: string;
  badge?: string;
}[] = [
  {
    id: "gemini",
    name: "Google Gemini (AI Studio)",
    placeholder: "AIzaSy...",
    hint: "Default cloud System-1 decider (Gemini 2.5 Flash-Lite logprobs) & Gemini Live voice",
    badge: "Default Cloud",
  },
  {
    id: "open_ai",
    name: "OpenAI",
    placeholder: "sk-proj-...",
    hint: "GPT-5.2 planner, OpenAI logprobs decider & OpenAI Realtime voice",
  },
  {
    id: "anthropic",
    name: "Anthropic",
    placeholder: "sk-ant-...",
    hint: "Claude Sonnet 4.6 vision & desktop planning",
  },
  {
    id: "open_router_zdr",
    name: "OpenRouter (ZDR)",
    placeholder: "sk-or-v1-...",
    hint: "Zero Data Retention multi-model routing",
    badge: "ZDR",
  },
];

const LOCAL_BACKENDS: {
  id: ProviderKind;
  name: string;
  defaultUrl: string;
  suggestedModels: string[];
}[] = [
  {
    id: "ollama",
    name: "Ollama",
    defaultUrl: "http://127.0.0.1:11434/v1",
    suggestedModels: ["qwen3:8b", "qwen2.5vl:7b", "llama3.2:latest", "nemotron-mini"],
  },
  {
    id: "llama_cpp",
    name: "llama.cpp Server",
    defaultUrl: "http://127.0.0.1:8080/v1",
    suggestedModels: ["local-gguf", "qwen2.5-vl-7b-q4", "gemma-3-12b"],
  },
  {
    id: "vllm",
    name: "vLLM",
    defaultUrl: "http://127.0.0.1:8000/v1",
    suggestedModels: ["Qwen/Qwen2.5-VL-7B-Instruct", "nvidia/Llama-3.1-Nemotron-8B"],
  },
];

const DECIDER_TIERS: {
  id: System1DeciderTier;
  name: string;
  locality: "Cloud Default" | "Local Fallback" | "Opt-In Custom URL" | "Local";
  latency: string;
}[] = [
  {
    id: "gemini_decision2",
    name: "Gemini 2.5 Flash-Lite Logprobs",
    locality: "Cloud Default",
    latency: "40–140 ms",
  },
  {
    id: "ollama_logprobs",
    name: "Ollama Logprobs",
    locality: "Local Fallback",
    latency: "14–65 ms",
  },
  {
    id: "open_ai_luna",
    name: "OpenAI Logprobs / Custom",
    locality: "Opt-In Custom URL",
    latency: "45–150 ms",
  },
  { id: "jev", name: "Jev (Custom / Local)", locality: "Opt-In Custom URL", latency: "15–70 ms" },
  { id: "local_nemotron8b", name: "Nemotron 8B", locality: "Local", latency: "12–55 ms" },
];

export function ProvidersPanel({
  config,
  accounts,
  savedSecrets,
  onSelectAccount,
  onSelectLocalModel,
  onRefreshAccounts,
  onSaveSecret,
  onSaveProviders,
  isLight,
}: ProvidersPanelProps) {
  const [claudeTosChecked, setClaudeTosChecked] = useState(false);
  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [savingSecretFor, setSavingSecretFor] = useState<string | null>(null);
  const [localBackend, setLocalBackend] = useState<ProviderKind>("ollama");
  const [localUrl, setLocalUrl] = useState("http://127.0.0.1:11434/v1");
  const [localModel, setLocalModel] = useState("qwen3:8b");
  const [localStatus, setLocalStatus] = useState<"idle" | "checking" | "saved">("idle");
  const [notice, setNotice] = useState<{ kind: "ok" | "warn" | "err"; text: string } | null>(null);
  const noticeTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
      }
    };
  }, []);

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";
  const innerCardBg = isLight
    ? "border-slate-900/12 bg-white/55"
    : "border-white/10 bg-black/20";
  const inputCls = isLight
    ? "bg-white/85 border-slate-900/15 text-slate-900 placeholder:text-slate-500"
    : "bg-black/30 border-white/15 text-zinc-100 placeholder:text-zinc-500";
  const okBadgeCls = isLight
    ? "bg-emerald-500/15 text-emerald-700"
    : "bg-emerald-500/20 text-emerald-300";
  const warnBadgeCls = isLight
    ? "bg-amber-500/15 text-amber-800"
    : "bg-amber-500/20 text-amber-300";
  const errBadgeCls = isLight
    ? "bg-rose-500/15 text-rose-700"
    : "bg-rose-500/15 text-rose-300";

  const flash = (kind: "ok" | "warn" | "err", text: string) => {
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    setNotice({ kind, text });
    noticeTimerRef.current = window.setTimeout(() => {
      noticeTimerRef.current = null;
      setNotice(null);
    }, 4000);
  };

  const standardAccounts = accounts.accounts.filter((a) => !a.requires_tos_opt_in);
  const claudeAccount = accounts.accounts.find((a) => a.id === "claude");
  const isPreviewMock = accounts.source === "standalone_preview";

  const handleActivateAccount = async (account: DetectedProviderAccount) => {
    if (!account.detected) {
      flash("err", `${account.name} (${account.binary}) is not installed on this host.`);
      return;
    }
    if (!canActivateAccount(account, claudeTosChecked)) {
      flash("err", "Check the ToS opt-in box before activating Claude CLI.");
      return;
    }
    try {
      await onSelectAccount(account.id, account.requires_tos_opt_in ? true : undefined);
      flash("ok", `Activated ${account.name} (${account.binary})`);
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveKey = async (providerId: ProviderKind, displayName: string) => {
    const raw = (keyDrafts[providerId] ?? "").trim();
    if (!raw) return;
    setSavingSecretFor(providerId);
    try {
      const resp = await onSaveSecret(providerId, raw);
      setKeyDrafts((prev) => ({ ...prev, [providerId]: "" }));
      const formatted = formatSecretStorageNotice(displayName, resp);
      flash(formatted.kind, formatted.text);
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    } finally {
      setSavingSecretFor(null);
    }
  };

  const handleSelectLocalPreset = (kind: ProviderKind) => {
    setLocalBackend(kind);
    const preset = LOCAL_BACKENDS.find((b) => b.id === kind);
    if (preset) {
      const existing = config.providers.find((p) => p.profile.kind === kind);
      setLocalUrl(existing?.profile.base_url || preset.defaultUrl);
      setLocalModel(existing?.profile.default_model || preset.suggestedModels[0]);
    }
    setLocalStatus("idle");
  };

  const handleSaveLocalModel = async () => {
    setLocalStatus("checking");
    try {
      await onSelectLocalModel(localBackend, localUrl.trim(), localModel.trim());
      setLocalStatus("saved");
      flash("ok", `Active local model: ${localModel.trim()} (${localUrl.trim()})`);
    } catch (err) {
      setLocalStatus("idle");
      flash("err", err instanceof Error ? err.message : String(err));
    }
  };

  const activeLocalSpec =
    LOCAL_BACKENDS.find((b) => b.id === localBackend) ?? LOCAL_BACKENDS[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <UserCheck className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
            Accounts &amp; Providers
          </h2>
          <p className={`text-sm ${muted}`}>
            Use your existing provider account directly with zero API keys, save BYOK keys to
            your OS Keychain, or connect a local Ollama / llama.cpp / vLLM server.
          </p>
        </div>

        {notice && (
          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium ${
              notice.kind === "err"
                ? errBadgeCls
                : notice.kind === "warn"
                  ? warnBadgeCls
                  : ""
            }`}
            style={
              notice.kind === "ok"
                ? {
                    backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                    color: "var(--lg-accent-ink)",
                  }
                : undefined
            }
          >
            {notice.kind === "ok" ? (
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            )}
            <span>{notice.text}</span>
          </span>
        )}
      </div>

      {/* SECTION 1: Use Your Existing Provider Account (No API Key Needed) */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-sm font-semibold flex items-center gap-2">
              <Sparkles className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
              Use Your Existing Provider Account (No API Key Needed)
              {isPreviewMock && (
                <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${warnBadgeCls}`}>
                  Preview Mock
                </span>
              )}
            </div>
            <p className={`text-xs ${muted}`}>
              Symbiosis detects signed-in desktop agent CLIs on your machine and routes planning
              safely without exposing raw shell tools.
            </p>
          </div>

          <button
            type="button"
            onClick={async () => {
              try {
                await onRefreshAccounts();
                flash("ok", "Refreshed detected provider accounts");
              } catch (err) {
                flash("err", err instanceof Error ? err.message : String(err));
              }
            }}
            className="flex items-center gap-1.5 rounded-full border border-current/15 px-3 py-1 text-xs font-medium transition hover:border-[var(--lg-accent)]"
          >
            <RefreshCw className="h-3 w-3" />
            Re-scan
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {standardAccounts.map((acc) => {
            const activatable = canActivateAccount(acc, claudeTosChecked);
            return (
              <div
                key={acc.id}
                className={`rounded-2xl border p-4 flex flex-col justify-between gap-3 transition ${cardBg}`}
                style={
                  acc.active
                    ? {
                        borderColor: "var(--lg-accent)",
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.1)",
                        boxShadow: "0 0 0 1px var(--lg-accent)",
                      }
                    : undefined
                }
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold">{acc.name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                        acc.detected
                          ? isPreviewMock
                            ? warnBadgeCls
                            : okBadgeCls
                          : isLight
                            ? "bg-slate-900/10 text-slate-600"
                            : "bg-slate-500/20 text-slate-400"
                      }`}
                    >
                      {acc.detected ? (isPreviewMock ? "Preview Mock" : "Detected") : "Not Installed"}
                    </span>
                  </div>

                  <div className="font-mono text-[11px] opacity-80">
                    CLI: <code>{acc.binary}</code>
                    {acc.binary_path ? ` · ${acc.binary_path}` : ""}
                  </div>

                  <p className={`text-xs leading-snug ${muted}`}>{acc.description}</p>
                  {!acc.detected && (
                    <p className={`text-[11px] font-medium ${isLight ? "text-amber-800" : "text-amber-300"}`}>
                      Install <code>{acc.binary}</code> on PATH and click Re-scan to activate.
                    </p>
                  )}
                </div>

                <button
                  type="button"
                  disabled={!activatable}
                  onClick={() => void handleActivateAccount(acc)}
                  className="w-full rounded-xl px-3 py-2 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-40"
                  style={
                    acc.active
                      ? {
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.2)",
                          color: "var(--lg-accent-ink)",
                        }
                      : {
                          backgroundColor: "var(--lg-accent)",
                          color: "#071018",
                        }
                  }
                >
                  {acc.active
                    ? "Active Account ✓"
                    : acc.detected
                      ? "Activate Account"
                      : `Install ${acc.binary} First`}
                </button>
              </div>
            );
          })}
        </div>

        {/* Explicit Opt-In Claude Account Card with 1-Line ToS Note */}
        {claudeAccount && (
          <div className={`rounded-2xl border p-4 flex flex-col justify-between gap-3 sm:flex-row sm:items-center ${cardBg}`}>
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold">{claudeAccount.name}</span>
                <span className="font-mono text-[11px] opacity-75">({claudeAccount.binary})</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                    claudeAccount.detected
                      ? okBadgeCls
                      : isLight
                        ? "bg-slate-900/10 text-slate-600"
                        : "bg-slate-500/20 text-slate-400"
                  }`}
                >
                  {claudeAccount.detected ? "Detected" : "Not Installed"}
                </span>
              </div>
              <p className={`text-xs ${muted}`}>
                {claudeAccount.tos_note ??
                  "Opt-in only: confirm compliance with Anthropic Terms of Service before routing subscription CLI output."}
              </p>
              {!claudeAccount.detected && (
                <p className={`text-[11px] font-medium ${isLight ? "text-amber-800" : "text-amber-300"}`}>
                  Install <code>{claudeAccount.binary}</code> CLI on PATH before opting in.
                </p>
              )}
              <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                <input
                  type="checkbox"
                  checked={claudeAccount.tos_accepted || claudeTosChecked}
                  onChange={(e) => setClaudeTosChecked(e.target.checked)}
                  className="accent-[var(--lg-accent)]"
                />
                <span>I opt in and acknowledge the Claude CLI Terms of Service note</span>
              </label>
            </div>

            <button
              type="button"
              disabled={!canActivateAccount(claudeAccount, claudeTosChecked)}
              onClick={() => void handleActivateAccount(claudeAccount)}
              className="rounded-xl border border-current/15 px-4 py-2 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-40 shrink-0"
              style={
                claudeAccount.active
                  ? {
                      borderColor: "var(--lg-accent)",
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                      color: "var(--lg-accent-ink)",
                    }
                  : undefined
              }
            >
              {claudeAccount.active
                ? "Active ✓"
                : claudeAccount.detected
                  ? "Activate Opt-In"
                  : "Not Installed"}
            </button>
          </div>
        )}
      </div>

      {/* SECTION 2: API Keys (Optional BYOK + Gemini 2.5 Flash-Lite Logprobs) */}
      <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
        <div className="space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-semibold flex items-center gap-2">
              <KeyRound className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
              API Keys (Optional BYOK + Gemini 2.5 Flash-Lite Logprobs)
            </div>
            <span className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${okBadgeCls}`}>
              <ShieldCheck className="h-3 w-3" />
              OS Keychain Preferred · Never Plaintext
            </span>
          </div>
          <p className={`text-xs ${muted}`}>
            <strong>Default cloud decider:</strong> A Google AI Studio key enables{" "}
            <code>gemini-2.5-flash-lite</code> 1-token logprobs System-1 routing and{" "}
            <strong>Gemini Live</strong> voice (with local <strong>Ollama Logprobs</strong> as
            offline fallback). Custom decision URLs remain opt-in.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {BYOK_PROVIDERS.map((prov) => {
            const brokerView = config.providers.find((p) => p.profile.kind === prov.id);
            const masked = savedSecrets[prov.id];
            const configured = Boolean(masked || brokerView?.api_key_configured);
            const draft = keyDrafts[prov.id] ?? "";
            const isSaving = savingSecretFor === prov.id;

            return (
              <div
                key={prov.id}
                className={`rounded-xl border p-3.5 space-y-2.5 ${innerCardBg}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Cloud className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
                    <span className="text-xs font-semibold">{prov.name}</span>
                    {prov.badge && (
                      <span
                        className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                        style={{
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                          color: "var(--lg-accent-ink)",
                        }}
                      >
                        {prov.badge}
                      </span>
                    )}
                  </div>

                  {configured && (
                    <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${okBadgeCls}`}>
                      {masked ? formatSavedSecretBadge(masked) : "Saved ••••"}
                    </span>
                  )}
                </div>

                <p className={`text-[11px] ${muted}`}>{prov.hint}</p>

                <div className="flex items-center gap-2">
                  <input
                    type="password"
                    aria-label={`${prov.name} API key`}
                    value={draft}
                    onChange={(e) =>
                      setKeyDrafts((prev) => ({ ...prev, [prov.id]: e.target.value }))
                    }
                    placeholder={
                      configured ? "Paste new key to rotate…" : prov.placeholder
                    }
                    className={`flex-1 rounded-lg border px-3 py-1.5 text-xs outline-none ${inputCls}`}
                  />
                  <button
                    type="button"
                    disabled={!draft.trim() || isSaving}
                    onClick={() => void handleSaveKey(prov.id, prov.name)}
                    className="rounded-lg px-3 py-1.5 text-xs font-semibold transition disabled:opacity-40 shrink-0"
                    style={{
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.2)",
                      color: "var(--lg-accent-ink)",
                    }}
                  >
                    {isSaving ? "Saving…" : "Save Key"}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* SECTION 3: Local Models (Ollama / llama.cpp / vLLM) */}
      <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-sm font-semibold flex items-center gap-2">
              <Server className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
              Local Models (Ollama / llama.cpp / vLLM)
            </div>
            <p className={`text-xs ${muted}`}>
              Run 100% private desktop planning on your own GPU or Apple Silicon over loopback.
              Persisted via <code>PUT /v1/accounts/select</code>.
            </p>
          </div>
          <span className={`rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${okBadgeCls}`}>
            {localStatus === "saved"
              ? "Active Local Endpoint ✓"
              : config.active_planner === localBackend
                ? "Active Local Planner"
                : "Loopback Ready"}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {LOCAL_BACKENDS.map((b) => (
            <button
              key={b.id}
              type="button"
              onClick={() => handleSelectLocalPreset(b.id)}
              className="rounded-full border border-current/15 px-3 py-1 text-xs font-medium transition"
              style={
                localBackend === b.id
                  ? {
                      borderColor: "var(--lg-accent)",
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                      color: "var(--lg-accent-ink)",
                    }
                  : undefined
              }
            >
              {b.name}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="space-y-1 text-xs">
            <span className={muted}>Base URL</span>
            <input
              type="text"
              value={localUrl}
              onChange={(e) => setLocalUrl(e.target.value)}
              className={`w-full rounded-xl border px-3 py-2 text-xs font-mono outline-none ${inputCls}`}
            />
          </label>

          <label className="space-y-1 text-xs">
            <span className={muted}>Model Name</span>
            <input
              type="text"
              list="local-model-suggestions"
              value={localModel}
              onChange={(e) => setLocalModel(e.target.value)}
              className={`w-full rounded-xl border px-3 py-2 text-xs font-mono outline-none ${inputCls}`}
            />
            <datalist id="local-model-suggestions">
              {activeLocalSpec.suggestedModels.map((m) => (
                <option key={m} value={m} />
              ))}
            </datalist>
          </label>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            {activeLocalSpec.suggestedModels.map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setLocalModel(m)}
                className="rounded-full border border-current/10 px-2.5 py-0.5 text-[10px] font-mono hover:border-[var(--lg-accent)]"
              >
                {m}
              </button>
            ))}
          </div>

          <button
            type="button"
            disabled={!localUrl.trim() || !localModel.trim() || localStatus === "checking"}
            onClick={() => void handleSaveLocalModel()}
            className="rounded-xl px-4 py-2 text-xs font-semibold transition disabled:opacity-45"
            style={{ backgroundColor: "var(--lg-accent)", color: "#071018" }}
          >
            {localStatus === "checking" ? "Saving…" : "Use Local Model"}
          </button>
        </div>
      </div>

      {/* Compact System-1 Fast Decider Strip */}
      <div className={`rounded-2xl border p-4 space-y-3 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider opacity-80">
            <Cpu className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
            System-1 Fast Decider (1-Token Logprobs · Custom URLs Opt-In)
          </div>
          <span className={`font-mono text-[11px] ${muted}`}>
            Cap: {config.decider_timeout_ms} ms
          </span>
        </div>

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
          {DECIDER_TIERS.map((tier) => {
            const active = config.active_decider === tier.id;
            return (
              <button
                key={tier.id}
                type="button"
                onClick={async () => {
                  try {
                    await onSaveProviders({ active_decider: tier.id });
                    flash("ok", `Decider set to ${tier.name}`);
                  } catch (err) {
                    flash("err", err instanceof Error ? err.message : String(err));
                  }
                }}
                className="rounded-xl border border-current/10 p-2.5 text-left transition"
                style={
                  active
                    ? {
                        borderColor: "var(--lg-accent)",
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
                      }
                    : undefined
                }
              >
                <div className="text-xs font-semibold truncate">{tier.name}</div>
                <div className="mt-1 flex items-center justify-between gap-1 text-[10px]">
                  <span style={{ color: "var(--lg-accent-ink)" }} className="font-mono">
                    {tier.latency}
                  </span>
                  <span className={`truncate ${muted}`}>{tier.locality}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
