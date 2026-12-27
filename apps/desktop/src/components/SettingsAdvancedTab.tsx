import { useState } from "react";
import { Check, Copy, Cpu, Crosshair, RefreshCw, Terminal } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { brokerClient } from "../lib/brokerClient";
import { buildMcpClientSnippets } from "./DiagnosticsPanel";
import type { StreamFeedItem } from "./LiveCommandPanel";
import type {
  DoctorDiagnostics,
  GrounderBackendKind,
  GrounderStatusResponse,
  ProvidersResponse,
  SessionLogsResponse,
  System1DeciderTier,
  UpdateGrounderRequest,
  UpdateProvidersRequest,
} from "../types";

const CLOUD_GROUNDER_FALLBACKS: { id: GrounderBackendKind; label: string }[] = [
  { id: "gemini_computer_use", label: "Gemini Cloud" },
  { id: "openai_computer_use", label: "OpenAI Vision" },
  { id: "claude_computer_use", label: "Claude Vision" },
  { id: "openrouter_gui", label: "OpenRouter (Holo / UI-TARS)" },
];

const DECIDER_TIERS: { id: System1DeciderTier; label: string }[] = [
  { id: "gemini_decision2", label: "Gemini Flash-Lite (Fast Decision)" },
  { id: "open_ai_luna", label: "OpenAI Fast Decider" },
  { id: "jev", label: "JEV Local Fast Classifier" },
  { id: "local_nemotron8b", label: "Local Nemotron 8B" },
  { id: "ollama_logprobs", label: "Ollama Logprobs" },
];

export interface SettingsAdvancedTabProps {
  providers: ProvidersResponse;
  grounder?: GrounderStatusResponse;
  onSaveProviders: (update: UpdateProvidersRequest) => Promise<void>;
  onUpdateGrounder?: (patch: UpdateGrounderRequest) => Promise<void>;
  recentEvents: StreamFeedItem[];
}

export function SettingsAdvancedTab({
  providers,
  grounder,
  onSaveProviders,
  onUpdateGrounder,
  recentEvents,
}: SettingsAdvancedTabProps) {
  const [decider, setDecider] = useState<System1DeciderTier>(providers.active_decider);
  const [timeoutMs, setTimeoutMs] = useState(String(providers.decider_timeout_ms));
  const [biasCancel, setBiasCancel] = useState(providers.bias_cancellation_enabled);
  const [savingDecider, setSavingDecider] = useState(false);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const [localUrl, setLocalUrl] = useState(
    grounder?.config.local_url ?? "http://127.0.0.1:8090"
  );
  const [localModel, setLocalModel] = useState(
    grounder?.config.local_model ?? "Dexter-1-0.8B"
  );
  const [cloudFallback, setCloudFallback] = useState<GrounderBackendKind>(
    grounder?.config.cloud_fallback ?? "gemini_computer_use"
  );
  const [geminiModel, setGeminiModel] = useState(
    grounder?.config.gemini_model ?? "gemini-3.5-flash-lite"
  );
  const [openaiModel, setOpenaiModel] = useState(
    grounder?.config.openai_model ?? "gpt-4.1-mini"
  );
  const [claudeModel, setClaudeModel] = useState(
    grounder?.config.claude_model ?? "claude-sonnet-4-6"
  );
  const [openrouterModel, setOpenrouterModel] = useState(
    grounder?.config.openrouter_model ?? "bytedance/ui-tars-1.5-7b"
  );
  const [grounderTimeoutMs, setGrounderTimeoutMs] = useState(
    String(grounder?.config.timeout_ms ?? 2500)
  );
  const [refineClickWithLabel, setRefineClickWithLabel] = useState(
    grounder?.config.refine_click_with_label ?? true
  );
  const [savingGrounder, setSavingGrounder] = useState(false);
  const [grounderSavedMsg, setGrounderSavedMsg] = useState<string | null>(null);
  const [grounderErrMsg, setGrounderErrMsg] = useState<string | null>(null);

  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [doctor, setDoctor] = useState<DoctorDiagnostics | null>(null);
  const [loadingDoctor, setLoadingDoctor] = useState(false);
  const [sessionLogs, setSessionLogs] = useState<SessionLogsResponse | null>(null);
  const [loadingLogs, setLoadingLogs] = useState(false);

  const snippets = buildMcpClientSnippets();

  const runDoctor = async () => {
    setLoadingDoctor(true);
    try {
      const diag = await brokerClient.getDoctorDiagnostics();
      setDoctor(diag);
    } finally {
      setLoadingDoctor(false);
    }
  };

  const loadSessionLogs = async () => {
    setLoadingLogs(true);
    try {
      const logs = await brokerClient.getSessionLogs(100);
      setSessionLogs(logs);
    } finally {
      setLoadingLogs(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Detailed GUI Grounder Endpoints & Models */}
      {grounder && onUpdateGrounder && (
        <Card size="sm" className="lg-surface border">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Crosshair className="h-4 w-4 text-primary" />
              GUI Grounder Endpoints &amp; Models
            </CardTitle>
            <CardDescription>
              Configure local llama-server URL, cloud fallback priority, model IDs, and timeout.
            </CardDescription>
          </CardHeader>
          <CardContent className="gap-3.5">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">Local llama-server URL</span>
                <Input
                  value={localUrl}
                  onChange={(e) => setLocalUrl(e.target.value)}
                  placeholder="http://127.0.0.1:8090"
                  className="h-9 font-mono text-xs"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">Local GPU Model</span>
                <Input
                  value={localModel}
                  onChange={(e) => setLocalModel(e.target.value)}
                  placeholder="Dexter-1-0.8B"
                  className="h-9 font-mono text-xs"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">Auto Cloud Fallback</span>
                <Select
                  value={cloudFallback}
                  onValueChange={(val) => {
                    if (val) setCloudFallback(val as GrounderBackendKind);
                  }}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CLOUD_GROUNDER_FALLBACKS.map((opt) => (
                      <SelectItem key={opt.id} value={opt.id}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">Grounder Timeout (ms)</span>
                <Input
                  type="number"
                  min={200}
                  max={5000}
                  value={grounderTimeoutMs}
                  onChange={(e) => setGrounderTimeoutMs(e.target.value)}
                  className="h-9 font-mono text-xs"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">Gemini Grounding Model</span>
                <Input
                  value={geminiModel}
                  onChange={(e) => setGeminiModel(e.target.value)}
                  placeholder="gemini-3.5-flash-lite"
                  className="h-9 font-mono text-xs"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">OpenAI Grounding Model</span>
                <Input
                  value={openaiModel}
                  onChange={(e) => setOpenaiModel(e.target.value)}
                  placeholder="gpt-4.1-mini"
                  className="h-9 font-mono text-xs"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">Claude Grounding Model</span>
                <Input
                  value={claudeModel}
                  onChange={(e) => setClaudeModel(e.target.value)}
                  placeholder="claude-sonnet-4-6"
                  className="h-9 font-mono text-xs"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium">OpenRouter GUI Model</span>
                <Input
                  value={openrouterModel}
                  onChange={(e) => setOpenrouterModel(e.target.value)}
                  placeholder="bytedance/ui-tars-1.5-7b"
                  className="h-9 font-mono text-xs"
                />
              </div>
            </div>

            {grounder.openrouter_presets.length > 0 && (
              <div className="flex flex-col gap-1.5">
                <span className="text-[11px] text-muted-foreground">OpenRouter Presets</span>
                <div className="flex flex-wrap gap-1.5">
                  {grounder.openrouter_presets.map((preset) => (
                    <Button
                      key={preset.id}
                      type="button"
                      size="xs"
                      variant={openrouterModel === preset.id ? "default" : "outline"}
                      onClick={() => setOpenrouterModel(preset.id)}
                    >
                      {preset.label}
                    </Button>
                  ))}
                </div>
              </div>
            )}

            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="text-xs font-medium">Refine Labeled Clicks</div>
                <div className="text-[11px] text-muted-foreground">
                  Automatically refine click(x, y, target_label) coordinates via the active grounder.
                </div>
              </div>
              <Switch
                checked={refineClickWithLabel}
                onCheckedChange={setRefineClickWithLabel}
                aria-label="Refine Labeled Clicks"
              />
            </div>

            <div className="flex items-center justify-between gap-2">
              <span className={`text-xs ${grounderErrMsg ? "text-destructive" : "text-emerald-500"}`}>
                {grounderErrMsg ?? grounderSavedMsg}
              </span>
              <Button
                type="button"
                size="xs"
                disabled={savingGrounder}
                onClick={async () => {
                  setSavingGrounder(true);
                  setGrounderSavedMsg(null);
                  setGrounderErrMsg(null);
                  try {
                    const parsedTimeout = Math.max(
                      200,
                      Math.min(5000, Number(grounderTimeoutMs) || 2500)
                    );
                    await onUpdateGrounder({
                      local_url: localUrl.trim(),
                      local_model: localModel.trim(),
                      cloud_fallback: cloudFallback,
                      gemini_model: geminiModel.trim(),
                      openai_model: openaiModel.trim(),
                      claude_model: claudeModel.trim(),
                      openrouter_model: openrouterModel.trim(),
                      timeout_ms: parsedTimeout,
                      refine_click_with_label: refineClickWithLabel,
                    });
                    setGrounderSavedMsg("Saved");
                  } catch (err) {
                    setGrounderErrMsg(err instanceof Error ? err.message : String(err));
                  } finally {
                    setSavingGrounder(false);
                  }
                }}
              >
                {savingGrounder ? "Saving…" : "Save Grounder Config"}
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Fast Decision Model Config */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-primary" />
            Fast Decision Model
          </CardTitle>
          <CardDescription>
            Power-user tuning for the fast action classifier and response timeout.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-3.5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium">Decision Engine</span>
              <Select
                value={decider}
                onValueChange={(val) => {
                  if (val) setDecider(val as System1DeciderTier);
                }}
              >
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {DECIDER_TIERS.map((tier) => (
                    <SelectItem key={tier.id} value={tier.id}>
                      {tier.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium">Timeout (ms)</span>
              <Input
                type="number"
                min={50}
                max={5000}
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(e.target.value)}
                className="h-9 font-mono text-xs"
              />
            </div>
          </div>

          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Bias Calibration</div>
              <div className="text-[11px] text-muted-foreground">
                Reduce candidate ordering bias during rapid action selection.
              </div>
            </div>
            <Switch
              checked={biasCancel}
              onCheckedChange={setBiasCancel}
              aria-label="Bias Calibration"
            />
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-emerald-500">{savedMsg}</span>
            <Button
              type="button"
              size="xs"
              disabled={savingDecider}
              onClick={async () => {
                setSavingDecider(true);
                setSavedMsg(null);
                try {
                  const parsed = Math.max(50, Math.min(5000, Number(timeoutMs) || 250));
                  await onSaveProviders({
                    active_decider: decider,
                    decider_timeout_ms: parsed,
                    bias_cancellation_enabled: biasCancel,
                  });
                  setSavedMsg("Saved");
                } finally {
                  setSavingDecider(false);
                }
              }}
            >
              {savingDecider ? "Saving…" : "Save Model Config"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* MCP Quick-Connect Snippets */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-primary" />
            MCP Connect Config
          </CardTitle>
          <CardDescription>
            Connect Claude Code, Codex, Cursor, OpenCode, or Antigravity via MCP.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-2.5">
          {snippets.map((item) => (
            <div
              key={item.id}
              className="flex flex-col gap-1.5 rounded-lg border border-border/70 bg-muted/40 p-2.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold">{item.name}</span>
                  <Badge variant="outline" className="text-[10px]">
                    {item.format}
                  </Badge>
                </div>
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  onClick={() => {
                    void navigator.clipboard?.writeText(item.snippet);
                    setCopiedId(item.id);
                    window.setTimeout(() => setCopiedId(null), 1600);
                  }}
                  className="gap-1"
                >
                  {copiedId === item.id ? (
                    <>
                      <Check className="h-3 w-3" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy
                    </>
                  )}
                </Button>
              </div>
              <pre className="overflow-x-auto rounded bg-background/80 p-2 font-mono text-[11px] text-muted-foreground">
                {item.snippet}
              </pre>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* System Diagnostics / Doctor */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Diagnostics &amp; Doctor</CardTitle>
              <CardDescription>
                Inspect live OS backends, hotkeys, and broker bridge status.
              </CardDescription>
            </div>
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={loadingDoctor}
              onClick={() => void runDoctor()}
              className="gap-1.5"
            >
              <RefreshCw className={`h-3 w-3 ${loadingDoctor ? "animate-spin" : ""}`} />
              {doctor ? "Re-run Doctor" : "Run Doctor"}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {!doctor ? (
            <p className="text-xs text-muted-foreground">
              Click Run Doctor to probe capture, audio, secret store, and hotkey status.
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
              <div className="rounded-md border border-border/60 p-2">
                <div className="text-[10px] text-muted-foreground">Broker</div>
                <div className="font-mono">
                  {doctor.broker_connected
                    ? `127.0.0.1:${doctor.broker_port ?? 47777}`
                    : "Standalone Preview"}
                </div>
              </div>
              <div className="rounded-md border border-border/60 p-2">
                <div className="text-[10px] text-muted-foreground">Display &amp; OS</div>
                <div className="font-mono">
                  {doctor.host.os}/{doctor.host.arch} · {doctor.host.display_server}
                </div>
              </div>
              <div className="rounded-md border border-border/60 p-2">
                <div className="text-[10px] text-muted-foreground">Capture Backend</div>
                <div className="font-mono truncate">{doctor.host.capture_backend}</div>
              </div>
              <div className="rounded-md border border-border/60 p-2">
                <div className="text-[10px] text-muted-foreground">Secret Store</div>
                <div className="font-mono truncate">{doctor.host.secret_store}</div>
              </div>
              <div className="rounded-md border border-border/60 p-2 sm:col-span-2">
                <div className="text-[10px] text-muted-foreground">Hotkeys</div>
                <div className="font-mono">
                  Summon: {doctor.hotkeys.summon_shortcut} · Stop:{" "}
                  {doctor.hotkeys.emergency_stop_shortcut}
                </div>
                {doctor.hotkeys.fallback_notice && (
                  <p className="mt-1 text-[11px] text-muted-foreground">
                    {doctor.hotkeys.fallback_notice}
                  </p>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Session Logs (Redacted) */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Session Logs</CardTitle>
              <CardDescription>
                Redacted per-turn runtime traces from GET /v1/logs and ~/.config/symbiosis/session.log.
              </CardDescription>
            </div>
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={loadingLogs}
              onClick={() => void loadSessionLogs()}
              className="gap-1.5"
            >
              <RefreshCw className={`h-3 w-3 ${loadingLogs ? "animate-spin" : ""}`} />
              {sessionLogs ? "Refresh Logs" : "Load Logs"}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {!sessionLogs ? (
            <p className="text-xs text-muted-foreground">
              Click Load Logs to inspect recent per-turn latency, actions, and playback diagnostics.
            </p>
          ) : sessionLogs.entries.length === 0 ? (
            <p className="text-xs text-muted-foreground">No session log entries recorded yet.</p>
          ) : (
            <div className="flex flex-col gap-2">
              {sessionLogs.log_file_path && (
                <div className="font-mono text-[10px] text-muted-foreground truncate">
                  File: {sessionLogs.log_file_path}
                </div>
              )}
              <ScrollArea className="max-h-56">
                <div className="flex flex-col gap-1 font-mono text-[11px]">
                  {sessionLogs.entries.map((entry, idx) => (
                    <div
                      key={`${entry.timestamp_ms}-${idx}`}
                      className="flex items-start gap-2 rounded bg-muted/50 px-2 py-1"
                    >
                      <Badge variant="outline" className="text-[9px] shrink-0">
                        {entry.stage}
                      </Badge>
                      <span className="text-muted-foreground break-all">{entry.message}</span>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Raw Event Stream */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle>Raw Event Stream</CardTitle>
          <CardDescription>Live bridge events for debugging.</CardDescription>
        </CardHeader>
        <CardContent>
          {recentEvents.length === 0 ? (
            <p className="text-xs text-muted-foreground">No events recorded yet.</p>
          ) : (
            <ScrollArea className="max-h-48">
              <div className="flex flex-col gap-1.5 font-mono text-[11px]">
                {recentEvents.map((ev) => (
                  <div
                    key={ev.id}
                    className="flex items-start gap-2 rounded bg-muted/50 px-2 py-1"
                  >
                    <Badge variant="outline" className="text-[9px] shrink-0">
                      {ev.kind}
                    </Badge>
                    <span className="text-muted-foreground break-all">{ev.summary}</span>
                  </div>
                ))}
              </div>
            </ScrollArea>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
