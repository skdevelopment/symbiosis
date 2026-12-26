import { useEffect, useState } from "react";
import { ShieldAlert, ShieldCheck, Clock, EyeOff } from "lucide-react";
import type { ReplayStep, RiskTier } from "../types";

interface ReplayPanelProps {
  steps: ReplayStep[];
  sessionId: string;
  isLight: boolean;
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

function totalLatency(step: ReplayStep): number {
  const { capture_ms, grounding_ms, safety_gate_ms, decider_ms, execution_ms } = step.latency;
  return capture_ms + grounding_ms + safety_gate_ms + decider_ms + execution_ms;
}

export function ReplayPanel({ steps, sessionId, isLight }: ReplayPanelProps) {
  const [selectedIdx, setSelectedIdx] = useState(Math.max(0, steps.length - 1));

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
        <h2 className="text-lg font-semibold tracking-tight">Timeline &amp; Frame Replay</h2>
        <p className={`text-sm ${muted}`}>No captured epochs in session {sessionId} yet.</p>
      </div>
    );
  }

  const current = steps[selectedIdx] ?? steps[steps.length - 1];
  const totalMs = Math.max(0.1, totalLatency(current));
  const risk = RISK_BADGE[current.risk_tier];

  const latencySegments = [
    { label: "Capture", ms: current.latency.capture_ms, color: "#38BDF8" },
    { label: "Grounding", ms: current.latency.grounding_ms, color: "#34D399" },
    { label: "L0 Safety", ms: current.latency.safety_gate_ms, color: "#A78BFA" },
    { label: "System-1 Decider", ms: current.latency.decider_ms, color: "#F59E0B" },
    { label: "Execution", ms: current.latency.execution_ms, color: "#FB7185" },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">Replay Studio</h2>
          <p className={`text-sm ${muted}`}>
            Scrub captured epochs for session <code className="font-mono text-xs">{sessionId}</code>{" "}
            to inspect grounding tiers, latency ledgers, password blackout counts, and L0 verdicts.
          </p>
        </div>
        <span
          className="rounded-full px-3 py-1 text-xs font-medium"
          style={{
            backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
            color: "var(--lg-accent)",
          }}
        >
          {steps.length} epochs recorded
        </span>
      </div>

      {/* Interactive Timeline Scrubber + Inspector */}
      <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <span className="font-mono font-semibold">Epoch #{current.epoch}</span>
            <span className={`rounded-full px-2.5 py-0.5 font-medium ${risk.cls}`}>
              {risk.label}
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
            <div className="font-medium">{current.grounding_tier}</div>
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

        {/* Per-Step Latency Breakdown Ledger */}
        <div className="pt-2 border-t border-current/10 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
              Per-Step Latency Ledger
            </span>
            <span className="font-mono font-semibold" style={{ color: "var(--lg-accent)" }}>
              {totalMs.toFixed(1)} ms total
            </span>
          </div>

          <div className="flex h-2 w-full overflow-hidden rounded-full bg-current/10">
            {latencySegments.map((seg) =>
              seg.ms > 0 ? (
                <div
                  key={seg.label}
                  style={{
                    width: `${Math.max(4, (seg.ms / totalMs) * 100)}%`,
                    backgroundColor: seg.color,
                  }}
                  title={`${seg.label}: ${seg.ms.toFixed(1)} ms`}
                />
              ) : null
            )}
          </div>

          <div className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-5">
            {latencySegments.map((seg) => (
              <div key={seg.label} className="flex items-center justify-between rounded-lg bg-current/[0.04] px-2.5 py-1.5">
                <span className="flex items-center gap-1.5">
                  <span
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: seg.color }}
                  />
                  <span className={muted}>{seg.label}</span>
                </span>
                <span className="font-mono font-medium">{seg.ms.toFixed(1)}ms</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Chronological Timeline List */}
      <div className="space-y-2">
        {steps.map((step, idx) => {
          const active = idx === selectedIdx;
          const badge = RISK_BADGE[step.risk_tier];
          return (
            <button
              key={`${step.epoch}-${step.action_id}`}
              type="button"
              onClick={() => setSelectedIdx(idx)}
              className={`w-full flex flex-col justify-between gap-2 rounded-xl border px-4 py-3 text-left text-xs transition sm:flex-row sm:items-center ${cardBg}`}
              style={active ? { borderColor: "var(--lg-accent)" } : undefined}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono opacity-60">#{step.epoch}</span>
                <span className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${badge.cls}`}>
                  {badge.label}
                </span>
                <span className="font-medium">{step.action_summary}</span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className={`font-mono ${muted}`}>{totalLatency(step).toFixed(1)}ms</span>
                <span style={{ color: "var(--lg-accent)" }} className="font-medium">
                  {step.status}
                </span>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}
