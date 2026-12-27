import { useState } from "react";
import { Check, KeyRound, RefreshCw, Server, Sparkles } from "lucide-react";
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
  ProviderAccountKind,
  ProviderAccountsReport,
  ProviderKind,
  ProvidersResponse,
  SaveSecretResponse,
} from "../types";

const KEY_ROWS: { kind: ProviderKind; label: string; placeholder: string }[] = [
  { kind: "gemini", label: "Google Gemini", placeholder: "AIza…" },
  { kind: "open_ai", label: "OpenAI", placeholder: "sk-…" },
  { kind: "open_router_zdr", label: "OpenRouter", placeholder: "sk-or-…" },
];

export interface SettingsAccountsTabProps {
  accounts: ProviderAccountsReport;
  providers: ProvidersResponse;
  savedSecrets: Record<string, string>;
  onSelectAccount: (accountId: ProviderAccountKind, tosOptIn?: boolean) => Promise<void>;
  onRefreshAccounts: () => Promise<void>;
  onSaveSecret: (provider: string, secret: string) => Promise<SaveSecretResponse>;
  onSelectLocalModel: (backend: ProviderKind, baseUrl: string, model: string) => Promise<void>;
}

export function SettingsAccountsTab({
  accounts,
  providers,
  savedSecrets,
  onSelectAccount,
  onRefreshAccounts,
  onSaveSecret,
  onSelectLocalModel,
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
