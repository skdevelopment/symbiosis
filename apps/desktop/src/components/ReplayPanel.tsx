import { useEffect, useState } from "react";
import { ShieldAlert, ShieldCheck, Clock, EyeOff, Code2, Layers } from "lucide-react";
import type { LatencyBreakdown, ReplayStep, RiskTier } from "../types";

interface ReplayPanelProps {
  steps: ReplayStep[];
  sessionId: string;
  isLight: boolean;
}

export interface LatencyStage {
  id: string;
  label: string;
  ms: number;
  color: string;
}

const RISK_BADGE: Record<RiskTier, { label: string; cls: string }> = {
  read_only: {
    label: "Read-Only",
    cls: "bg-sky-500/15 text-sky-400",
  },
  standard: {
    label: "Standard",
    cls: "bg-emerald-500/15 text-emerald-400",
  },
  consequential: {
    label: "Consequential",
    cls: "bg-amber-500/20 text-amber-400",
  },
  hard_forbidden: {
    label: "Hard Forbidden",
    cls: "bg-rose-500/20 text-rose-400",
  },
};

function formatTime(ms: number): string {
  return new Date(ms).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

/**
 * Produces the canonical 6-stage pipeline latency breakdown:
 * capture -> VAD/STT -> System-1 decider -> planner/grounding -> SafetyGate -> input.
 */
export function buildLatencyStages(latency: LatencyBreakdown): LatencyStage[] {
  const plannerAndGrounding = (latency.planner_ms ?? 0) + latency.grounding_ms;
  return [
    { id: "capture", label: "Capture", ms: latency.capture_ms, color: "#38BDF8" },
    { id: "vad_stt", label: "VAD / STT", ms: latency.vad_stt_ms ?? 0, color: "#2DD4BF" },
    { id: "decider", label: "System-1 Decider", ms: latency.decider_ms, color: "#F59E0B" },
    { id: "planner", label: "Planner & Ground", ms: plannerAndGrounding, color: "#34D399" },
    { id: "safety_gate", label: "SafetyGate", ms: latency.safety_gate_ms, color: "#A78BFA" },
    { id: "input", label: "Input", ms: latency.execution_ms, color: "#FB7185" },
  ];
}

export function totalLatency(step: ReplayStep): number {
  return buildLatencyStages(step.latency).reduce((acc, s) => acc + s.ms, 0);
}

export function ReplayPanel({ steps, sessionId, isLight }: ReplayPanelProps) {
  const [selectedIdx, setSelectedIdx] = useState(Math.max(0, steps.length - 1));
  const [highlightedStage, setHighlightedStage] = useState<string | null>(null);

  useEffect(() => {
    setSelectedIdx((prev) =>
      steps.length === 0 ? 0 : Math.min(prev, steps.length - 1)
    );
  }, [steps.length]);

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";

  if (steps.length === 0) {
    return (
      <div className="space-y-2">
        <h2 className="text-lg font-semibold tracking-tight">Replay &amp; Latency Studio</h2>
        <p className={`text-sm ${muted}`}>No captured epochs in session {sessionId} yet.</p>
      </div>
    );
  }

  const current = steps[selectedIdx] ?? steps[steps.length - 1];
  const stages = buildLatencyStages(current.latency);
  const totalMs = Math.max(0.1, totalLatency(current));
  const risk = RISK_BADGE[current.risk_tier];

  const payloadPreview = current.action_payload ?? {
    action_id: current.action_id,
    epoch: current.epoch,
    app: current.app,
    surface: current.surface,
    summary: current.action_summary,
    grounding_tier: current.grounding_tier,
    risk_tier: current.risk_tier,
    safety_verdict: current.safety_verdict,
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">Replay &amp; Latency Studio</h2>
          <p className={`text-sm ${muted}`}>
            Inspect per-stage pipeline latency (Capture &rarr; VAD/STT &rarr; System-1 Decider
            &rarr; Planner &rarr; SafetyGate &rarr; Input) and click any epoch to audit its action
            payload, grounding tier, and safety verdict.
          </p>
        </div>
        <span
          className="rounded-full px-3 py-1 text-xs font-medium"
          style={{
            backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
            color: "var(--lg-accent-ink)",
          }}
        >
          {steps.length} epochs · {sessionId}
        </span>
      </div>

      {/* Interactive Timeline Scrubber + Clickable Step Inspector */}
      <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono font-semibold">Epoch #{current.epoch}</span>
            <span className="font-mono opacity-65">{current.action_id}</span>
            <span className={`rounded-full px-2.5 py-0.5 font-medium ${risk.cls}`}>
              {risk.label}
            </span>
            <span className="rounded-full bg-current/[0.07] px-2.5 py-0.5 text-[10px] font-medium">
              {current.surface === "foreground_primary" ? "Foreground" : "BG Bonus"}
            </span>
          </div>
          <span className={`font-mono ${muted}`}>{formatTime(current.timestamp_ms)}</span>
        </div>

        <input
          type="range"
          min={0}
          max={Math.max(0, steps.length - 1)}
          value={selectedIdx}
          onChange={(e) => setSelectedIdx(Number(e.target.value))}
          className="w-full accent-[var(--lg-accent)]"
          aria-label="Replay timeline scrubber"
        />

        <div className="text-sm font-medium">{current.action_summary}</div>

        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
          <div className="space-y-0.5">
            <div className={muted}>Target App</div>
            <div className="font-medium">{current.app}</div>
          </div>
          <div className="space-y-0.5">
            <div className={muted}>Grounding Tier</div>
            <div className="font-medium flex items-center gap-1">
              <Layers className="h-3.5 w-3.5 shrink-0 opacity-70" />
              <span className="truncate">{current.grounding_tier}</span>
            </div>
          </div>
          <div className="space-y-0.5">
            <div className={muted}>Safety Verdict</div>
            <div className="font-medium flex items-center gap-1">
              {current.risk_tier === "hard_forbidden" ? (
                <ShieldAlert className="h-3.5 w-3.5 text-rose-400 shrink-0" />
              ) : (
                <ShieldCheck
                  className="h-3.5 w-3.5 shrink-0"
                  style={{ color: "var(--lg-accent)" }}
                />
              )}
              <span className="truncate">{current.safety_verdict}</span>
            </div>
          </div>
          <div className="space-y-0.5">
            <div className={muted}>Pre-JPEG Masking</div>
            <div className="font-medium flex items-center gap-1">
              <EyeOff className="h-3.5 w-3.5 opacity-70" />
              {current.masked_password_boxes} box(es) +4px
            </div>
          </div>
        </div>

        {/* 6-Stage Visual Per-Stage Latency Breakdown */}
        <div className="pt-3 border-t border-current/10 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
              Pipeline Latency Breakdown
            </span>
            <div className="flex items-center gap-2">
              <span className={`text-[11px] ${muted}`}>
                {totalMs <= 50 ? "Fast-path (<50ms)" : "Deliberative path"}
              </span>
              <span className="font-mono font-semibold" style={{ color: "var(--lg-accent-ink)" }}>
                {totalMs.toFixed(1)} ms total
              </span>
            </div>
          </div>

          <div
            className="flex h-3 w-full overflow-hidden rounded-full bg-current/10"
            role="img"
            aria-label="Per-stage latency breakdown bar"
          >
            {stages.map((seg) =>
              seg.ms > 0 ? (
                <div
                  key={seg.id}
                  onMouseEnter={() => setHighlightedStage(seg.id)}
                  onMouseLeave={() => setHighlightedStage(null)}
                  style={{
                    width: `${Math.max(3, (seg.ms / totalMs) * 100)}%`,
                    backgroundColor: seg.color,
                    opacity:
                      highlightedStage === null || highlightedStage === seg.id ? 1 : 0.35,
                  }}
                  className="transition-opacity duration-150"
                  title={`${seg.label}: ${seg.ms.toFixed(1)} ms (${Math.round((seg.ms / totalMs) * 100)}%)`}
                />
              ) : null
            )}
          </div>

          <div className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-3 lg:grid-cols-6">
            {stages.map((seg) => {
              const pct = Math.round((seg.ms / totalMs) * 100);
              const active = highlightedStage === seg.id;
              return (
                <div
                  key={seg.id}
                  onMouseEnter={() => setHighlightedStage(seg.id)}
                  onMouseLeave={() => setHighlightedStage(null)}
                  className="flex flex-col justify-between gap-1 rounded-xl border border-current/10 bg-current/[0.03] px-2.5 py-2 transition"
                  style={active ? { borderColor: seg.color } : undefined}
                >
                  <span className="flex items-center gap-1.5">
                    <span
                      className="h-2 w-2 rounded-full shrink-0"
                      style={{ backgroundColor: seg.color }}
                    />
                    <span className={`truncate ${muted}`}>{seg.label}</span>
                  </span>
                  <div className="flex items-baseline justify-between font-mono">
                    <span className="font-semibold">{seg.ms.toFixed(1)}ms</span>
                    <span className={`text-[10px] ${muted}`}>{pct}%</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Structured Action Payload Inspector */}
        <div className="pt-3 border-t border-current/10 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold flex items-center gap-1.5">
              <Code2 className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
              Action Payload &amp; Verdict Inspector
            </span>
            <span className={`font-mono text-[10px] ${muted}`}>{current.status}</span>
          </div>
          <pre
            className={`overflow-x-auto rounded-xl border border-current/10 p-3 text-[11px] font-mono leading-relaxed ${
              isLight ? "bg-slate-900/[0.04] text-slate-800" : "bg-black/35 text-zinc-200"
            }`}
          >
            {JSON.stringify(payloadPreview, null, 2)}
          </pre>
        </div>
      </div>

      {/* Clickable Chronological Step List */}
      <div className="space-y-2">
        {steps.map((step, idx) => {
          const active = idx === selectedIdx;
          const badge = RISK_BADGE[step.risk_tier];
          const stepTotal = Math.max(0.1, totalLatency(step));
          const stepStages = buildLatencyStages(step.latency);
          return (
            <button
              key={`${step.epoch}-${step.action_id}`}
              type="button"
              onClick={() => setSelectedIdx(idx)}
              className={`w-full flex flex-col gap-2 rounded-xl border px-4 py-3 text-left text-xs transition ${cardBg}`}
              style={
                active
                  ? {
                      borderColor: "var(--lg-accent)",
                      boxShadow: "0 0 0 1px rgba(var(--lg-accent-rgb), 0.35)",
                    }
                  : undefined
              }
            >
              <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono opacity-60">#{step.epoch}</span>
                  <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${badge.cls}`}>
                    {badge.label}
                  </span>
                  <span className="font-medium">{step.action_summary}</span>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className={`text-[11px] ${muted}`}>{step.grounding_tier}</span>
                  <span className={`font-mono ${muted}`}>{stepTotal.toFixed(1)}ms</span>
                  <span style={{ color: "var(--lg-accent-ink)" }} className="font-medium">
                    {step.status}
                  </span>
                </div>
              </div>
              {/* Mini inline latency ribbon */}
              <div className="flex h-1 w-full overflow-hidden rounded-full bg-current/10">
                {stepStages.map((seg) =>
                  seg.ms > 0 ? (
                    <div
                      key={seg.id}
                      style={{
                        width: `${Math.max(2, (seg.ms / stepTotal) * 100)}%`,
                        backgroundColor: seg.color,
                      }}
                    />
                  ) : null
                )}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
