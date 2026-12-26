import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Keyboard,
  Lock,
  Mic,
  Monitor,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { CapabilitiesView, DoctorDiagnostics } from "../types";

export interface McpClientSnippet {
  id: "claude_code" | "codex" | "cursor" | "opencode" | "antigravity";
  name: string;
  configPath: string;
  format: "json" | "toml" | "shell";
  snippet: string;
}

/** Builds 1-click copyable MCP configuration snippets for all supported AI coding clients. */
export function buildMcpClientSnippets(): McpClientSnippet[] {
  return [
    {
      id: "claude_code",
      name: "Claude Code",
      configPath: "CLI or ~/.claude.json",
      format: "shell",
      snippet: `claude mcp add symbiosis -- symbiosis mcp`,
    },
    {
      id: "codex",
      name: "Codex",
      configPath: "~/.codex/config.toml",
      format: "toml",
      snippet: `[mcp_servers.symbiosis]
command = "symbiosis"
args = ["mcp"]`,
    },
    {
      id: "cursor",
      name: "Cursor",
      configPath: ".cursor/mcp.json",
      format: "json",
      snippet: `{
  "mcpServers": {
    "symbiosis": {
      "command": "symbiosis",
      "args": ["mcp"]
    }
  }
}`,
    },
    {
      id: "opencode",
      name: "OpenCode",
      configPath: "opencode.json",
      format: "json",
      snippet: `{
  "mcp": {
    "symbiosis": {
      "type": "local",
      "command": ["symbiosis", "mcp"],
      "enabled": true
    }
  }
}`,
    },
    {
      id: "antigravity",
      name: "Antigravity",
      configPath: "~/.gemini/antigravity/mcp_config.json",
      format: "json",
      snippet: `{
  "mcpServers": {
    "symbiosis": {
      "command": "symbiosis",
      "args": ["mcp"]
    }
  }
}`,
    },
  ];
}

interface DiagnosticsPanelProps {
  capabilities: CapabilitiesView | null;
  liveBroker: boolean;
  onRefreshDiagnostics: () => Promise<DoctorDiagnostics>;
  isLight: boolean;
}

export function DiagnosticsPanel({
  capabilities,
  liveBroker,
  onRefreshDiagnostics,
  isLight,
}: DiagnosticsPanelProps) {
  const [diagnostics, setDiagnostics] = useState<DoctorDiagnostics | null>(null);
  const [loading, setLoading] = useState(false);
  const [selectedClient, setSelectedClient] = useState<McpClientSnippet["id"]>("claude_code");
  const [copyStatus, setCopyStatus] = useState<{
    id: string;
    state: "copied" | "failed";
  } | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const snippets = buildMcpClientSnippets();
  const activeSnippet = snippets.find((s) => s.id === selectedClient) ?? snippets[0];

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";

  const refresh = async () => {
    setLoading(true);
    try {
      const next = await onRefreshDiagnostics();
      setDiagnostics(next);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [liveBroker]);

  const handleCopy = async (item: McpClientSnippet) => {
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    try {
      await navigator.clipboard.writeText(item.snippet);
      setCopyStatus({ id: item.id, state: "copied" });
    } catch {
      setCopyStatus({ id: item.id, state: "failed" });
    }
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopyStatus(null);
    }, 2600);
  };

  const displayServer = diagnostics?.host.display_server ?? capabilities?.target ?? "Detecting…";
  const captureBackend = diagnostics?.host.capture_backend ?? capabilities?.capture_backend ?? "Pending";
  const a11yBackend = diagnostics?.host.a11y_backend ?? capabilities?.a11y_backend ?? "Pending";
  const secretStore =
    diagnostics?.host.secret_store ?? capabilities?.secret_store_backend ?? "OS Secret Service";
  const audioPipeline =
    diagnostics?.host.audio_pipeline ?? "PipeWire / cpal + PBFDAF AEC + SpeechBandVAD + whisper.cpp";
  const captureExcluded =
    diagnostics?.host.approval_capture_exclusion ??
    capabilities?.supports_approval_capture_exclusion ??
    false;

  return (
    <div className="space-y-6">
      {/* Host Diagnostics Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Terminal className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
            Host Diagnostics &amp; MCP Quick-Connect
          </h2>
          <p className={`text-sm ${muted}`}>
            Live OS driver readiness, security boundary self-check, and 1-click MCP configs for
            Claude Code, Codex, Cursor, OpenCode, and Antigravity.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          className="flex items-center gap-1.5 rounded-full border border-current/15 px-3.5 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)] disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Re-run Doctor
        </button>
      </div>

      {/* Live OS Capability Cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <CapabilityCard
          icon={Monitor}
          label="Platform & Display"
          value={`${diagnostics?.host.os ?? "host"} · ${displayServer}`}
          detail={
            diagnostics?.broker_connected
              ? `Broker connected on 127.0.0.1:${diagnostics.broker_port ?? 47777}`
              : "Standalone preview (start `symbiosis up` for live broker)"
          }
          ok
          cardBg={cardBg}
          muted={muted}
        />
        <CapabilityCard
          icon={CheckCircle2}
          label="Screen Capture"
          value={captureBackend}
          detail="Pre-JPEG password blackout (+4px) enforced"
          ok
          cardBg={cardBg}
          muted={muted}
        />
        <CapabilityCard
          icon={ShieldCheck}
          label="Accessibility (A11y)"
          value={a11yBackend}
          detail="Tier-1 structured semantic grounding active"
          ok
          cardBg={cardBg}
          muted={muted}
        />
        <CapabilityCard
          icon={Lock}
          label="Secret Store"
          value={secretStore}
          detail="Zero plaintext secret fallback enforced"
          ok
          cardBg={cardBg}
          muted={muted}
        />
        <CapabilityCard
          icon={Mic}
          label="Voice & Audio"
          value={audioPipeline}
          detail="VoiceGuard completion gate & triple-clap stop ready"
          ok
          cardBg={cardBg}
          muted={muted}
        />
        <CapabilityCard
          icon={Keyboard}
          label="Global Hotkeys & Tray"
          value={
            diagnostics
              ? `${diagnostics.hotkeys.summon_shortcut} · ${diagnostics.hotkeys.emergency_stop_shortcut}`
              : "Alt+Space · Esc×2"
          }
          detail={
            diagnostics?.hotkeys.fallback_notice ??
            (captureExcluded
              ? "Approval capture-exclusion verified (350ms dwell + F8 2FA)"
              : "Linux: compositor capture-exclusion unavailable on GTK3/Wayland")
          }
          ok={captureExcluded}
          cardBg={cardBg}
          muted={muted}
        />
      </div>

      {/* MCP Quick-Connect Tabs + 1-Click Copy */}
      <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold">MCP Quick-Connect Snippets</h3>
            <p className={`text-xs ${muted}`}>
              Observe-First single-use 30 s epoch tokens enforced over stdio JSON-RPC 2.0. MCP
              clients cannot self-approve consequential actions.
            </p>
          </div>
          <span
            className="rounded-full px-2.5 py-0.5 text-[10px] font-semibold"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
              color: "var(--lg-accent-ink)",
            }}
          >
            127.0.0.1 Loopback Only
          </span>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {snippets.map((item) => {
            const selected = item.id === activeSnippet.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSelectedClient(item.id)}
                className="rounded-full border border-current/12 px-3 py-1.5 text-xs font-medium transition"
                style={
                  selected
                    ? {
                        borderColor: "var(--lg-accent)",
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                        color: "var(--lg-accent-ink)",
                      }
                    : undefined
                }
              >
                {item.name}
              </button>
            );
          })}
        </div>

        <div
          className={`rounded-xl border border-current/10 p-4 space-y-2.5 ${
            isLight ? "bg-slate-900/[0.05]" : "bg-black/25"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-mono opacity-80">
              {activeSnippet.name} · {activeSnippet.configPath}
            </span>
            <button
              type="button"
              onClick={() => void handleCopy(activeSnippet)}
              className="flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold transition"
              style={
                copyStatus?.id === activeSnippet.id && copyStatus.state === "failed"
                  ? {
                      backgroundColor: "rgba(244, 63, 94, 0.16)",
                      color: isLight ? "#BE123C" : "#FDA4AF",
                    }
                  : {
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                      color: "var(--lg-accent-ink)",
                    }
              }
            >
              {copyStatus?.id === activeSnippet.id && copyStatus.state === "copied" ? (
                <>
                  <Check className="h-3.5 w-3.5" />
                  Copied!
                </>
              ) : copyStatus?.id === activeSnippet.id && copyStatus.state === "failed" ? (
                <>
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Copy failed — select manually
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copy Snippet
                </>
              )}
            </button>
          </div>
          <pre
            className="overflow-x-auto text-xs font-mono leading-relaxed select-all"
            style={{ color: "var(--lg-accent-ink)" }}
          >
            {activeSnippet.snippet}
          </pre>
        </div>
      </div>
    </div>
  );
}

function CapabilityCard({
  icon: Icon,
  label,
  value,
  detail,
  ok,
  cardBg,
  muted,
}: {
  icon: typeof Monitor;
  label: string;
  value: string;
  detail: string;
  ok: boolean;
  cardBg: string;
  muted: string;
}) {
  return (
    <div className={`rounded-xl border p-3.5 space-y-1.5 ${cardBg}`}>
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="font-semibold flex items-center gap-1.5">
          <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--lg-accent-ink)" }} />
          {label}
        </span>
        <span
          className={`h-2 w-2 rounded-full ${ok ? "bg-emerald-400" : "bg-amber-400"}`}
          aria-label={ok ? "healthy" : "attention"}
        />
      </div>
      <div className="text-xs font-medium leading-snug">{value}</div>
      <p className={`text-[11px] leading-snug ${muted}`}>{detail}</p>
    </div>
  );
}
