import { useState } from "react";
import { Check, Copy, Crosshair, KeyRound, Play, RefreshCw, Server, Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  canActivateAccount,
  formatSavedSecretBadge,
  formatSecretStorageNotice,
} from "./ProvidersPanel";
import type {
  GrounderBackendKind,
  GrounderStatusResponse,
  GrounderTestResponse,
  ProviderAccountKind,
  ProviderAccountsReport,
  ProviderKind,
  ProvidersResponse,
  SaveSecretResponse,
  UpdateGrounderRequest,
} from "../types";

const KEY_ROWS: { kind: ProviderKind; label: string; placeholder: string }[] = [
  { kind: "gemini", label: "Google Gemini", placeholder: "AIza…" },
  { kind: "open_ai", label: "OpenAI", placeholder: "sk-…" },
  { kind: "anthropic", label: "Anthropic (Claude)", placeholder: "sk-ant-…" },
  { kind: "open_router_zdr", label: "OpenRouter", placeholder: "sk-or-…" },
];

export const GROUNDER_BACKEND_OPTIONS: {
  id: GrounderBackendKind;
  label: string;
  subtitle: string;
}[] = [
  {
    id: "auto",
    label: "Auto (Best Available)",
    subtitle: "A11y → Local GPU → Cloud fallback",
  },
  {
    id: "local_llama",
    label: "Local GPU (Dexter-1 / Holo-3.1)",
    subtitle: "Free & private via local llama-server",
  },
  {
    id: "gemini_computer_use",
    label: "Gemini Cloud",
    subtitle: "Fast vision grounding with Gemini key",
  },
  {
    id: "openai_computer_use",
    label: "OpenAI",
    subtitle: "OpenAI vision / Computer Use",
  },
  {
    id: "claude_computer_use",
    label: "Claude",
    subtitle: "Anthropic Claude vision grounding",
  },
  {
    id: "openrouter_gui",
    label: "OpenRouter (Holo / UI-TARS / GroundNext)",
    subtitle: "Hosted screen-trained GUI grounders",
  },
];

export interface SettingsAccountsTabProps {
  accounts: ProviderAccountsReport;
  providers: ProvidersResponse;
  savedSecrets: Record<string, string>;
  grounder?: GrounderStatusResponse;
  onSelectAccount: (accountId: ProviderAccountKind, tosOptIn?: boolean) => Promise<void>;
  onRefreshAccounts: () => Promise<void>;
  onSaveSecret: (provider: string, secret: string) => Promise<SaveSecretResponse>;
  onSelectLocalModel: (backend: ProviderKind, baseUrl: string, model: string) => Promise<void>;
  onUpdateGrounder?: (patch: UpdateGrounderRequest) => Promise<void>;
  onTestGrounder?: (target?: string) => Promise<GrounderTestResponse>;
  onRefreshGrounder?: () => Promise<void>;
}

export function SettingsAccountsTab({
  accounts,
  providers,
  savedSecrets,
  grounder,
  onSelectAccount,
  onRefreshAccounts,
  onSaveSecret,
  onSelectLocalModel,
  onUpdateGrounder,
  onTestGrounder,
  onRefreshGrounder,
}: SettingsAccountsTabProps) {
  const [claudeTos, setClaudeTos] = useState(false);
  const [busyAccount, setBusyAccount] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [accountError, setAccountError] = useState<string | null>(null);

  const [keyDrafts, setKeyDrafts] = useState<Record<string, string>>({});
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [keyNotice, setKeyNotice] = useState<{ kind: "ok" | "warn" | "err"; text: string } | null>(
    null
  );

  const [localBackend, setLocalBackend] = useState<ProviderKind>("ollama");
  const [localUrl, setLocalUrl] = useState("http://127.0.0.1:11434/v1");
  const [localModel, setLocalModel] = useState("qwen3:8b");
  const [savingLocal, setSavingLocal] = useState(false);

  const [switchingGrounder, setSwitchingGrounder] = useState<GrounderBackendKind | null>(null);
  const [testingGrounder, setTestingGrounder] = useState(false);
  const [refreshingGrounder, setRefreshingGrounder] = useState(false);
  const [copiedLlamaCmd, setCopiedLlamaCmd] = useState(false);
  const [grounderTestResult, setGrounderTestResult] = useState<GrounderTestResponse | null>(null);
  const [grounderError, setGrounderError] = useState<string | null>(null);

  const displayName = (id: ProviderAccountKind, fallback: string) => {
    if (id === "gemini_live") return "Gemini Live (Fastest — Live Screen + Voice)";
    if (id === "acp") return "OpenCode / ACP";
    if (id === "codex") return "Codex / ChatGPT";
    if (id === "claude") return "Claude";
    return fallback;
  };

  const geminiKeyConfigured = Boolean(
    providers.providers.find((p) => p.profile.kind === "gemini")?.api_key_configured ||
      savedSecrets["gemini"]
  );

  return (
    <div className="flex flex-col gap-5">
      {/* Detected AI Accounts */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Connected Accounts</CardTitle>
              <CardDescription>
                Use an AI account already signed in on this computer with one click.
              </CardDescription>
            </div>
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={refreshing}
              onClick={async () => {
                setRefreshing(true);
                try {
                  await onRefreshAccounts();
                } finally {
                  setRefreshing(false);
                }
              }}
              className="gap-1.5"
            >
              <RefreshCw className={`h-3 w-3 ${refreshing ? "animate-spin" : ""}`} />
              Rescan
            </Button>
          </div>
        </CardHeader>
        <CardContent className="gap-3">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            {accounts.accounts.map((acc) => {
              const effectiveAcc =
                acc.id === "gemini_live" && geminiKeyConfigured && !acc.detected
                  ? { ...acc, detected: true }
                  : acc;
              const canUse = canActivateAccount(
                effectiveAcc,
                claudeTos || effectiveAcc.tos_accepted
              );
              const subtitle =
                effectiveAcc.id === "gemini_live"
                  ? effectiveAcc.detected
                    ? "Live screen + voice (~0.4s/step)"
                    : "Save a Gemini API key below to enable"
                  : effectiveAcc.detected
                    ? "Detected on this device"
                    : "Not installed";
              return (
                <div
                  key={effectiveAcc.id}
                  className={`flex flex-col justify-between gap-3 rounded-lg border p-3 transition ${
                    effectiveAcc.active
                      ? "border-primary bg-accent/50 ring-1 ring-primary/30"
                      : "border-border/70"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <Sparkles className="h-4 w-4 text-primary shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-semibold truncate">
                          {displayName(effectiveAcc.id, effectiveAcc.name)}
                        </div>
                        <div className="text-[11px] text-muted-foreground">{subtitle}</div>
                      </div>
                    </div>

                    <Badge
                      variant={
                        effectiveAcc.active
                          ? "default"
                          : effectiveAcc.detected
                            ? "secondary"
                            : "outline"
                      }
                    >
                      {effectiveAcc.active
                        ? "Active"
                        : effectiveAcc.detected
                          ? effectiveAcc.id === "gemini_live"
                            ? "Fastest"
                            : "Ready"
                          : "Unavailable"}
                    </Badge>
                  </div>

                  {effectiveAcc.requires_tos_opt_in &&
                    effectiveAcc.detected &&
                    !effectiveAcc.tos_accepted && (
                      <label className="flex items-center justify-between gap-2 rounded-md bg-muted/60 px-2.5 py-1.5 text-[11px] text-muted-foreground">
                        <span>Confirm Anthropic ToS opt-in</span>
                        <Switch
                          size="sm"
                          checked={claudeTos}
                          onCheckedChange={setClaudeTos}
                          aria-label="Confirm Claude ToS"
                        />
                      </label>
                    )}

                  <div className="flex justify-end">
                    <Button
                      type="button"
                      size="xs"
                      variant={effectiveAcc.active ? "secondary" : "default"}
                      disabled={!canUse || effectiveAcc.active || busyAccount === effectiveAcc.id}
                      onClick={async () => {
                        setBusyAccount(effectiveAcc.id);
                        setAccountError(null);
                        try {
                          await onSelectAccount(
                            effectiveAcc.id,
                            effectiveAcc.requires_tos_opt_in
                              ? claudeTos || effectiveAcc.tos_accepted
                              : undefined
                          );
                        } catch (err) {
                          setAccountError(err instanceof Error ? err.message : String(err));
                        } finally {
                          setBusyAccount(null);
                        }
                      }}
                      className="gap-1"
                    >
                      {effectiveAcc.active ? (
                        <>
                          <Check className="h-3 w-3" />
                          In Use
                        </>
                      ) : busyAccount === effectiveAcc.id ? (
                        "Switching…"
                      ) : (
                        "Use"
                      )}
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
          {accountError && <p className="text-xs text-destructive">{accountError}</p>}
        </CardContent>
      </Card>

      {/* Click Precision (GUI Grounder) */}
      {grounder && (
        <Card size="sm" className="lg-surface border">
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2">
                  <Crosshair className="h-4 w-4 text-primary" />
                  Click Precision (GUI Grounder)
                </CardTitle>
                <CardDescription>
                  Dedicated screen-trained click locator for small buttons, sidebars, and icons.
                </CardDescription>
              </div>
              <div className="flex items-center gap-1.5">
                <Badge
                  variant={
                    grounder.status_badge.includes("Ready") ? "default" : "outline"
                  }
                >
                  {grounder.status_badge}
                </Badge>
                {onRefreshGrounder && (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    disabled={refreshingGrounder}
                    onClick={async () => {
                      setRefreshingGrounder(true);
                      try {
                        await onRefreshGrounder();
                      } finally {
                        setRefreshingGrounder(false);
                      }
                    }}
                    aria-label="Refresh grounder status"
                  >
                    <RefreshCw
                      className={`h-3 w-3 ${refreshingGrounder ? "animate-spin" : ""}`}
                    />
                  </Button>
                )}
                {onTestGrounder && (
                  <Button
                    type="button"
                    size="xs"
                    variant="secondary"
                    disabled={testingGrounder}
                    onClick={async () => {
                      setTestingGrounder(true);
                      setGrounderError(null);
                      try {
                        const res = await onTestGrounder();
                        setGrounderTestResult(res);
                      } catch (err) {
                        setGrounderError(err instanceof Error ? err.message : String(err));
                      } finally {
                        setTestingGrounder(false);
                      }
                    }}
                    className="gap-1"
                  >
                    <Play className="h-3 w-3" />
                    {testingGrounder ? "Testing…" : "Test Grounder"}
                  </Button>
                )}
              </div>
            </div>
          </CardHeader>
          <CardContent className="gap-3">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {GROUNDER_BACKEND_OPTIONS.map((opt) => {
                const selected = grounder.config.backend === opt.id;
                const ready =
                  opt.id === "auto"
                    ? grounder.local_health.reachable ||
                      grounder.gemini_ready ||
                      grounder.openai_ready ||
                      grounder.claude_ready ||
                      grounder.openrouter_ready
                    : opt.id === "local_llama"
                      ? grounder.local_health.reachable
                      : opt.id === "gemini_computer_use"
                        ? grounder.gemini_ready
                        : opt.id === "openai_computer_use"
                          ? grounder.openai_ready
                          : opt.id === "claude_computer_use"
                            ? grounder.claude_ready
                            : grounder.openrouter_ready;

                return (
                  <button
                    key={opt.id}
                    type="button"
                    disabled={switchingGrounder === opt.id}
                    aria-pressed={selected}
                    onClick={async () => {
                      if (!onUpdateGrounder || selected) return;
                      setSwitchingGrounder(opt.id);
                      setGrounderError(null);
                      try {
                        await onUpdateGrounder({ backend: opt.id });
                      } catch (err) {
                        setGrounderError(err instanceof Error ? err.message : String(err));
                      } finally {
                        setSwitchingGrounder(null);
                      }
                    }}
                    className={`flex flex-col items-start gap-1 rounded-lg border p-2.5 text-left transition cursor-pointer ${
                      selected
                        ? "border-primary bg-accent/50 ring-1 ring-primary/30"
                        : "border-border/70 hover:bg-muted/40"
                    }`}
                  >
                    <div className="flex w-full items-center justify-between gap-2">
                      <span className="text-xs font-semibold">{opt.label}</span>
                      <Badge
                        variant={selected ? "default" : ready ? "secondary" : "outline"}
                        className="text-[10px] shrink-0"
                      >
                        {selected
                          ? "Active"
                          : ready
                            ? "Ready"
                            : opt.id === "local_llama"
                              ? "Offline"
                              : "Key Needed"}
                      </Badge>
                    </div>
                    <span className="text-[11px] text-muted-foreground">{opt.subtitle}</span>
                  </button>
                );
              })}
            </div>

            {/* Local GPU llama-server live status + 1-click copy setup command */}
            <div className="flex flex-col gap-1.5 rounded-lg border border-border/70 bg-muted/40 p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs">
                  <span className="font-semibold">Local GPU Server</span>
                  <Badge
                    variant={grounder.local_health.reachable ? "secondary" : "outline"}
                    className="text-[10px]"
                  >
                    {grounder.local_health.status_label}
                  </Badge>
                </div>
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  onClick={() => {
                    void navigator.clipboard?.writeText(grounder.local_health.setup_command);
                    setCopiedLlamaCmd(true);
                    window.setTimeout(() => setCopiedLlamaCmd(false), 1600);
                  }}
                  className="gap-1"
                >
                  {copiedLlamaCmd ? (
                    <>
                      <Check className="h-3 w-3" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy GPU Command
                    </>
                  )}
                </Button>
              </div>
              <pre className="overflow-x-auto rounded bg-background/80 px-2 py-1.5 font-mono text-[11px] text-muted-foreground">
                {grounder.local_health.setup_command}
              </pre>
            </div>

            {grounderTestResult && (
              <p
                className={`text-xs font-mono ${
                  grounderTestResult.ok ? "text-emerald-500" : "text-amber-500"
                }`}
              >
                {grounderTestResult.message}
              </p>
            )}
            {grounderError && <p className="text-xs text-destructive">{grounderError}</p>}
          </CardContent>
        </Card>
      )}

      {/* API Keys (Saved Securely to Keyring) */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-primary" />
            API Keys
          </CardTitle>
          <CardDescription>
            Optional keys stored securely in your system keyring. Never stored in plain text.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-3">
          {KEY_ROWS.map((row) => {
            const view = providers.providers.find((p) => p.profile.kind === row.kind);
            const masked = savedSecrets[row.kind];
            const configured = Boolean(view?.api_key_configured || masked);
            const draft = keyDrafts[row.kind] ?? "";

            return (
              <div
                key={row.kind}
                className="flex flex-col gap-2 rounded-lg border border-border/70 p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className="text-xs font-semibold">{row.label}</span>
                  {configured && (
                    <Badge variant="secondary" className="text-[10px]">
                      {masked ? formatSavedSecretBadge(masked) : "Connected"}
                    </Badge>
                  )}
                </div>

                <div className="flex items-center gap-2 sm:w-72">
                  <Input
                    type="password"
                    value={draft}
                    onChange={(e) =>
                      setKeyDrafts((prev) => ({ ...prev, [row.kind]: e.target.value }))
                    }
                    placeholder={configured ? "Replace key…" : row.placeholder}
                    className="h-8 text-xs font-mono"
                  />
                  <Button
                    type="button"
                    size="xs"
                    disabled={!draft.trim() || savingKey === row.kind}
                    onClick={async () => {
                      setSavingKey(row.kind);
                      setKeyNotice(null);
                      try {
                        const res = await onSaveSecret(row.kind, draft);
                        setKeyDrafts((prev) => ({ ...prev, [row.kind]: "" }));
                        setKeyNotice(formatSecretStorageNotice(row.label, res));
                      } catch (err) {
                        setKeyNotice({
                          kind: "err",
                          text: err instanceof Error ? err.message : String(err),
                        });
                      } finally {
                        setSavingKey(null);
                      }
                    }}
                  >
                    {savingKey === row.kind ? "Saving…" : "Save"}
                  </Button>
                </div>
              </div>
            );
          })}

          {keyNotice && (
            <p
              className={`text-xs ${
                keyNotice.kind === "ok"
                  ? "text-emerald-500"
                  : keyNotice.kind === "warn"
                    ? "text-amber-500"
                    : "text-destructive"
              }`}
            >
              {keyNotice.text}
            </p>
          )}
        </CardContent>
      </Card>

      {/* Local Offline Models */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Server className="h-4 w-4 text-primary" />
            Local Models
          </CardTitle>
          <CardDescription>
            Connect a local model running on your machine with Ollama, LM Studio, or vLLM.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-3">
          <div className="flex flex-wrap gap-1.5">
            {(
              [
                { kind: "ollama", label: "Ollama", url: "http://127.0.0.1:11434/v1", model: "qwen3:8b" },
                { kind: "lm_studio", label: "LM Studio", url: "http://127.0.0.1:1234/v1", model: "local-model" },
                { kind: "vllm", label: "vLLM", url: "http://127.0.0.1:8000/v1", model: "local-model" },
              ] as const
            ).map((opt) => (
              <Button
                key={opt.kind}
                type="button"
                size="xs"
                variant={localBackend === opt.kind ? "default" : "outline"}
                onClick={() => {
                  setLocalBackend(opt.kind);
                  setLocalUrl(opt.url);
                  setLocalModel(opt.model);
                }}
              >
                {opt.label}
              </Button>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <Input
              value={localUrl}
              onChange={(e) => setLocalUrl(e.target.value)}
              placeholder="http://127.0.0.1:11434/v1"
              className="h-8 text-xs font-mono"
            />
            <Input
              value={localModel}
              onChange={(e) => setLocalModel(e.target.value)}
              placeholder="Model name"
              className="h-8 text-xs font-mono"
            />
          </div>

          <div className="flex justify-end">
            <Button
              type="button"
              size="xs"
              variant="secondary"
              disabled={savingLocal || !localUrl.trim() || !localModel.trim()}
              onClick={async () => {
                setSavingLocal(true);
                setAccountError(null);
                try {
                  await onSelectLocalModel(localBackend, localUrl, localModel);
                } catch (err) {
                  setAccountError(err instanceof Error ? err.message : String(err));
                } finally {
                  setSavingLocal(false);
                }
              }}
            >
              {savingLocal ? "Connecting…" : "Use Local Model"}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
