import { useState } from "react";
import {
  Activity,
  Cpu,
  Mic,
  Shield,
  Terminal,
  CheckCircle2,
  Lock,
  Film,
  Workflow,
  Palette,
  MousePointer2,
  Play,
} from "lucide-react";
import type {
  AuditEntry,
  ExecutionSurface,
  OperatingMode,
  ProviderItem,
  ReplayFrame,
  StudioTab,
  ThemeSpec,
  WorkflowItem,
} from "../types";
import { AppearancePanel } from "./AppearancePanel";

interface StudioConsoleProps {
  activeTab: StudioTab;
  onSelectTab: (tab: StudioTab) => void;
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  surface: ExecutionSurface;
  onSurfaceChange: (surface: ExecutionSurface) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  theme: ThemeSpec;
  onThemeChange: (next: ThemeSpec) => void;
  isLight: boolean;
}

const PROVIDERS: ProviderItem[] = [
  {
    name: "Gemini Decision 2 / OpenAI gpt-6-luna / Jev",
    role: "Decider",
    locality: "Cloud",
    protocol: "0 output tokens · noul/choice/score · 250ms fail-closed",
    latencyTarget: "15–120 ms",
  },
  {
    name: "Nemotron 3.5 Decision 8B / Ollama Logprobs",
    role: "Decider",
    locality: "Local",
    protocol: "max_tokens=1 · top_logprobs=20 · think=false",
    latencyTarget: "12–60 ms",
  },
  {
    name: "BYOK Zero-SDK (OpenAI, Anthropic, Gemini, OpenRouter ZDR)",
    role: "Planner",
    locality: "Cloud",
    protocol: "Pooled rustls HTTP/WS · no vendor SDK bloat",
    latencyTarget: "300–900 ms",
  },
  {
    name: "3-Tier Grounder (A11y+OCR -> Decider -> Dexter-1 / Holo-3.1)",
    role: "Grounder",
    locality: "Hybrid",
    protocol: "2× crop zoom + Allow/Don't Allow negation parity guard",
    latencyTarget: "<1 ms – 250 ms",
  },
  {
    name: "cpal + AEC3 + Silero VAD + Smart Turn + sherpa-onnx",
    role: "Speech",
    locality: "Hybrid",
    protocol: "140–250 ms speculative pre-pause STT + VoiceGuard",
    latencyTarget: "140 ms lead",
  },
];

const REPLAY_FRAMES: ReplayFrame[] = [
  {
    epoch: 101,
    timestamp: "15:57:58.120",
    app: "Firefox · docs.rs",
    surface: "foreground_primary",
    action: "Capture + Pre-JPEG Password Blackout (+4 px)",
    groundingTier: "Tier 0 (<1 ms)",
    latencyMs: "2.4 ms",
    maskedPasswordBoxes: 1,
    status: "Verified",
  },
  {
    epoch: 102,
    timestamp: "15:58:04.410",
    app: "Firefox · docs.rs",
    surface: "foreground_primary",
    action: "Move pointer & click 'Search' input (foreground voice)",
    groundingTier: "Tier 1 A11y+OCR",
    latencyMs: "4.1 ms",
    maskedPasswordBoxes: 0,
    status: "Executed",
  },
  {
    epoch: 103,
    timestamp: "15:58:07.880",
    app: "Slack",
    surface: "background_best_effort",
    action: "Invoke 'Mark Thread Read' via AT-SPI Action bonus",
    groundingTier: "Tier 1 A11y",
    latencyMs: "3.2 ms",
    maskedPasswordBoxes: 0,
    status: "Executed (BG Bonus)",
  },
  {
    epoch: 104,
    timestamp: "15:58:12.005",
    app: "Mail",
    surface: "foreground_primary",
    action: "Propose 'Send' to new recipient -> symbiosis-approval pill",
    groundingTier: "Tier 2 System-1 Choice (p=0.96)",
    latencyMs: "41 ms",
    maskedPasswordBoxes: 0,
    status: "Held for 350ms Human Dwell",
  },
];

const WORKFLOWS: WorkflowItem[] = [
  {
    id: "wf-1",
    name: "Morning Triage & Inbox Drafts",
    voiceTrigger: "“Symbiosis, triage my unread messages”",
    steps: 6,
    surface: "foreground_primary",
    maxRiskTier: "consequential",
    scopeSummary: "Mail, Slack · draft replies auto, sends require sealed approval",
  },
  {
    id: "wf-2",
    name: "PR Review & Local Test Sweep",
    voiceTrigger: "“Check open pull requests and run tests”",
    steps: 5,
    surface: "foreground_primary",
    maxRiskTier: "standard",
    scopeSummary: "Browser (github.com), Terminal · read-only + cargo test",
  },
  {
    id: "wf-3",
    name: "Quick Tab Cleanup",
    voiceTrigger: "“Group research tabs and close duplicates”",
    steps: 3,
    surface: "background_best_effort",
    maxRiskTier: "standard",
    scopeSummary: "Firefox / Chrome · best-effort CDP with foreground fallback",
  },
];

const AUDIT_LOG: AuditEntry[] = [
  {
    id: "evt-104",
    timestamp: "15:58:12",
    event: "MCP symbiosis_propose_action (Pay $450) -> held for symbiosis-approval",
    tier: "consequential",
    outcome: "Awaiting 350ms dwell + physical press-release",
  },
  {
    id: "evt-103",
    timestamp: "15:58:09",
    event: "SafetyGate L0 blocked obfuscated shell `rm${IFS}-rf /`",
    tier: "hard_forbidden",
    outcome: "Blocked deterministically (<1 ms)",
  },
  {
    id: "evt-102",
    timestamp: "15:58:04",
    event: "Foreground voice click resolved button 'Open Settings' in Firefox",
    tier: "standard",
    outcome: "Executed (4.1 ms)",
  },
  {
    id: "evt-101",
    timestamp: "15:57:58",
    event: "Pre-JPEG blackout applied (+4 px) to 1 password field",
    tier: "read_only",
    outcome: "Masked before capture encoding",
  },
];

const NAV_ITEMS: { id: StudioTab; label: string; icon: typeof Activity }[] = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "replay", label: "Timeline Replay", icon: Film },
  { id: "workflows", label: "Workflows", icon: Workflow },
  { id: "providers", label: "Providers & Deciders", icon: Cpu },
  { id: "voice", label: "Voice & Audio", icon: Mic },
  { id: "safety", label: "Safety & Audit", icon: Shield },
  { id: "appearance", label: "Appearance", icon: Palette },
  { id: "mcp", label: "MCP & API", icon: Terminal },
];

export function StudioConsole({
  activeTab,
  onSelectTab,
  mode,
  onModeChange,
  surface,
  onSurfaceChange,
  voiceListening,
  onToggleVoice,
  theme,
  onThemeChange,
  isLight,
}: StudioConsoleProps) {
  const [selectedFrameIdx, setSelectedFrameIdx] = useState(REPLAY_FRAMES.length - 1);
  const currentFrame = REPLAY_FRAMES[selectedFrameIdx] ?? REPLAY_FRAMES[0];

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-[232px_1fr]">
      {/* Liquid Glass Sidebar */}
      <nav className="lg-glass flex flex-row gap-1 overflow-x-auto rounded-2xl p-2 lg:flex-col h-fit">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onSelectTab(id)}
              className="flex items-center gap-2.5 rounded-xl px-3 py-2 text-sm font-medium transition whitespace-nowrap"
              style={
                active
                  ? {
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                      color: "var(--lg-accent)",
                    }
                  : undefined
              }
            >
              <Icon
                className="h-4 w-4 shrink-0"
                style={{ color: active ? "var(--lg-accent)" : undefined }}
              />
              <span>{label}</span>
            </button>
          );
        })}
      </nav>

      {/* Main Liquid Glass Content Surface */}
      <section className="lg-glass rounded-2xl p-6 sm:p-7">
        {activeTab === "overview" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h2 className="text-lg font-semibold tracking-tight">
                  Foreground Voice-First Runtime
                </h2>
                <p className={`text-sm ${muted}`}>
                  Full hands-free desktop control is the #1 primary surface across macOS, Windows,
                  and Linux, paired with best-effort background acting and always-on{" "}
                  <code>&lt;5 ms</code> preemption.
                </p>
              </div>
              <div className="flex items-center gap-1.5 rounded-full border border-current/10 p-1 text-xs">
                <button
                  type="button"
                  onClick={() => onSurfaceChange("foreground_primary")}
                  className="rounded-full px-3 py-1 font-medium transition"
                  style={
                    surface === "foreground_primary"
                      ? {
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                          color: "var(--lg-accent)",
                        }
                      : undefined
                  }
                >
                  Foreground Primary
                </button>
                <button
                  type="button"
                  onClick={() => onSurfaceChange("background_best_effort")}
                  className="rounded-full px-3 py-1 font-medium transition"
                  style={
                    surface === "background_best_effort"
                      ? {
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                          color: "var(--lg-accent)",
                        }
                      : undefined
                  }
                >
                  BG Bonus Eligible
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <StatCard
                title="Primary Control"
                value="Foreground"
                detail="Voice mouse + keyboard · BG bonus opportunistic"
                cardBg={cardBg}
                muted={muted}
              />
              <StatCard
                title="Hardware Preemption"
                value="< 5 ms"
                detail="MotionRing + Esc×2 always armed"
                cardBg={cardBg}
                muted={muted}
              />
              <StatCard
                title="Approval Boundary"
                value="Sealed L0"
                detail="350 ms dwell · TOCTOU ≤2% · timeout denies"
                cardBg={cardBg}
                muted={muted}
              />
            </div>

            <div className={`rounded-xl border p-4 text-xs space-y-2 ${cardBg}`}>
              <div className="font-semibold flex items-center gap-2">
                <MousePointer2 className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
                First-Class 3-OS Native Drivers (Foreground Primary + Best-Effort Background Bonus)
              </div>
              <p className={muted}>
                <strong className="opacity-100">macOS 14+:</strong> ScreenCaptureKit · AXUIElement ·
                CGEventPostToPid (+ AXPress/CDP bonus) · AppKit NSPanel Liquid Glass
              </p>
              <p className={muted}>
                <strong className="opacity-100">Windows 10/11:</strong> WGC/DXGI + HDR LUT · COM
                IUIAutomation2 · Tagged SendInput (+ UIA InvokePattern/CDP bonus) · LayeredWindow
              </p>
              <p className={muted}>
                <strong className="opacity-100">Linux Wayland + X11:</strong> Portal/PipeWire
                DMA-BUF · zbus AT-SPI2 · virtual-input/libei &amp; XTest (+ AT-SPI Action/CDP bonus)
                · wlr-layer-shell / XShape
              </p>
            </div>
          </div>
        )}

        {activeTab === "replay" && (
          <div className="space-y-5">
            <div>
              <h2 className="text-lg font-semibold tracking-tight">Timeline &amp; Frame Replay</h2>
              <p className={`text-sm ${muted}`}>
                Scrub captured epochs to inspect grounding tiers, pre-JPEG password blackout boxes,
                execution surfaces, and verification results.
              </p>
            </div>

            {/* Scrubber */}
            <div className={`rounded-xl border p-4 space-y-3 ${cardBg}`}>
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono">Epoch #{currentFrame.epoch}</span>
                <span className={muted}>{currentFrame.timestamp}</span>
              </div>
              <input
                type="range"
                min={0}
                max={REPLAY_FRAMES.length - 1}
                value={selectedFrameIdx}
                onChange={(e) => setSelectedFrameIdx(Number(e.target.value))}
                className="w-full accent-[var(--lg-accent)]"
              />
              <div className="grid grid-cols-2 gap-3 pt-1 text-xs sm:grid-cols-4">
                <div>
                  <div className={muted}>Target App</div>
                  <div className="font-medium mt-0.5">{currentFrame.app}</div>
                </div>
                <div>
                  <div className={muted}>Grounding Tier</div>
                  <div className="font-medium mt-0.5">{currentFrame.groundingTier}</div>
                </div>
                <div>
                  <div className={muted}>Latency</div>
                  <div className="font-medium mt-0.5">{currentFrame.latencyMs}</div>
                </div>
                <div>
                  <div className={muted}>Password Masking</div>
                  <div className="font-medium mt-0.5">
                    {currentFrame.maskedPasswordBoxes} box(es) +4px
                  </div>
                </div>
              </div>
            </div>

            {/* Frame List */}
            <div className="space-y-2">
              {REPLAY_FRAMES.map((frame, idx) => (
                <button
                  key={frame.epoch}
                  type="button"
                  onClick={() => setSelectedFrameIdx(idx)}
                  className={`w-full flex flex-col justify-between gap-1 rounded-xl border px-4 py-3 text-left text-xs transition sm:flex-row sm:items-center ${cardBg}`}
                  style={
                    idx === selectedFrameIdx
                      ? { borderColor: "var(--lg-accent)" }
                      : undefined
                  }
                >
                  <div>
                    <span className="font-mono opacity-60 mr-2">#{frame.epoch}</span>
                    <span className="font-medium">{frame.action}</span>
                  </div>
                  <span style={{ color: "var(--lg-accent)" }} className="font-medium">
                    {frame.status}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}

        {activeTab === "workflows" && (
          <div className="space-y-5">
            <div>
              <h2 className="text-lg font-semibold tracking-tight">Voice Workflows</h2>
              <p className={`text-sm ${muted}`}>
                Reusable multi-step desktop routines bound to user-origin{" "}
                <code>ScopeGuard</code> rules and sealed confirmation policies.
              </p>
            </div>
            <div className="space-y-3">
              {WORKFLOWS.map((wf) => (
                <div
                  key={wf.id}
                  className={`flex flex-col justify-between gap-3 rounded-xl border p-4 sm:flex-row sm:items-center ${cardBg}`}
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold">{wf.name}</span>
                      <span
                        className="rounded-full px-2 py-0.5 text-[10px] font-medium"
                        style={{
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                          color: "var(--lg-accent)",
                        }}
                      >
                        {wf.steps} steps
                      </span>
                    </div>
                    <div className="text-xs italic opacity-85">{wf.voiceTrigger}</div>
                    <div className={`text-xs ${muted}`}>{wf.scopeSummary}</div>
                  </div>
                  <button
                    type="button"
                    className="flex items-center gap-1.5 self-start rounded-full border border-current/15 px-3.5 py-1.5 text-xs font-medium transition hover:opacity-90 sm:self-center"
                    style={{ color: "var(--lg-accent)" }}
                  >
                    <Play className="h-3 w-3" />
                    Dry Run
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === "providers" && (
          <div className="space-y-4">
            <div>
              <h2 className="text-lg font-semibold tracking-tight">5-Role Pluggable Inference</h2>
              <p className={`text-sm ${muted}`}>
                System-1 Deciders run with zero output tokens, forward+reversed option bias
                cancellation, and 250 ms fail-closed escalation.
              </p>
            </div>
            <div className="space-y-3">
              {PROVIDERS.map((p) => (
                <div
                  key={p.name}
                  className={`flex flex-col justify-between gap-2 rounded-xl border p-4 sm:flex-row sm:items-center ${cardBg}`}
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span
                        className="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                        style={{
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                          color: "var(--lg-accent)",
                        }}
                      >
                        {p.role}
                      </span>
                      <span className="text-sm font-medium">{p.name}</span>
                    </div>
                    <p className={`mt-1 text-xs ${muted}`}>{p.protocol}</p>
                  </div>
                  <div className="text-right text-xs">
                    <div className="font-semibold">{p.latencyTarget}</div>
                    <div className={muted}>{p.locality}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === "voice" && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold tracking-tight">
              Hybrid Voice Pipeline &amp; VoiceGuard
            </h2>
            <p className={`text-sm ${muted}`}>
              Defaults to local cpal + WebRTC AEC3 (<code>sonora-aec3</code>) + Silero VAD + Smart
              Turn + idle-reclaimable <code>sherpa-onnx</code> speculative STT (140–250 ms
              pre-pause), with optional Gemini Live / OpenAI Realtime / Qwen Omni WebSockets.
            </p>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className={`rounded-xl border p-4 space-y-1.5 ${cardBg}`}>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <CheckCircle2 className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
                  VoiceGuard Completion Gate
                </div>
                <p className={`text-xs ${muted}`}>
                  Buffers assistant completion audio while actions execute or await confirmation.
                  Automatically drops hallucinated &ldquo;Done!&rdquo; utterances on failure, denial,
                  or preemption.
                </p>
              </div>
              <div className={`rounded-xl border p-4 space-y-1.5 ${cardBg}`}>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <Lock className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
                  Idle Worker Reclamation
                </div>
                <p className={`text-xs ${muted}`}>
                  Local <code>sherpa-onnx</code> STT worker releases model buffers after inactivity
                  to preserve desktop RAM while keeping wake latency minimal.
                </p>
              </div>
            </div>
          </div>
        )}

        {activeTab === "safety" && (
          <div className="space-y-4">
            <div>
              <h2 className="text-lg font-semibold tracking-tight">
                OWASP Agentic ASI01–10 &amp; Audit Log
              </h2>
              <p className={`text-sm ${muted}`}>
                Compile-time sealed <code>ReviewApproval</code>, L0 <code>SafetyGate</code>,
                user-only <code>ScopeGuard</code>, <code>PrivacyRedactor</code> (Luhn/IBAN/API/PEM),
                and stateful <code>CommitGuard</code>.
              </p>
            </div>
            <div className="space-y-2">
              {AUDIT_LOG.map((entry) => (
                <div
                  key={entry.id}
                  className={`flex flex-col justify-between gap-1 rounded-xl border px-4 py-3 text-xs sm:flex-row sm:items-center ${cardBg}`}
                >
                  <div>
                    <span className="font-mono opacity-60 mr-2">{entry.timestamp}</span>
                    <span>{entry.event}</span>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 font-medium ${
                      entry.tier === "hard_forbidden"
                        ? "bg-rose-500/20 text-rose-400"
                        : entry.tier === "consequential"
                          ? "bg-amber-500/20 text-amber-400"
                          : "bg-emerald-500/15 text-emerald-400"
                    }`}
                  >
                    {entry.outcome}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === "appearance" && (
          <AppearancePanel
            theme={theme}
            onThemeChange={onThemeChange}
            mode={mode}
            onModeChange={onModeChange}
            voiceListening={voiceListening}
            onToggleVoice={onToggleVoice}
            surface={surface}
            isLight={isLight}
          />
        )}

        {activeTab === "mcp" && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold tracking-tight">MCP Server &amp; Loopback API</h2>
            <p className={`text-sm ${muted}`}>
              Loopback HTTP/WS (<code>127.0.0.1:47777</code>) protected by{" "}
              <code>LocalOriginGuard</code> (CSRF, CSWSH, DNS-rebinding defense) + constant-time
              Bearer auth. MCP enforces Observe-First single-use 30 s epoch tokens and cannot
              self-approve confirmations.
            </p>
            <pre
              className={`overflow-x-auto rounded-xl border p-4 text-xs font-mono ${cardBg}`}
              style={{ color: "var(--lg-accent)" }}
            >
{`{
  "mcpServers": {
    "symbiosis": {
      "command": "symbiosis",
      "args": ["mcp"]
    }
  }
}`}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}

function StatCard({
  title,
  value,
  detail,
  cardBg,
  muted,
}: {
  title: string;
  value: string;
  detail: string;
  cardBg: string;
  muted: string;
}) {
  return (
    <div className={`rounded-xl border p-4 ${cardBg}`}>
      <div className={`text-xs ${muted}`}>{title}</div>
      <div className="mt-1 text-xl font-semibold tracking-tight">{value}</div>
      <div className={`mt-1 text-xs ${muted}`}>{detail}</div>
    </div>
  );
}
