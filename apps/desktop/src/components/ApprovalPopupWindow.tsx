import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  EyeOff,
  Keyboard,
  Lock,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import type { ActiveApprovalPayload, ApprovalCategory, ResolveApprovalResult } from "../types";

/** Mandatory anti-clickjacking dwell before Allow Once or F8 unlocks. */
export const APPROVAL_MIN_DWELL_MS = 350;

export interface ArmingComputation {
  elapsedMs: number;
  remainingMs: number;
  progressPct: number;
  isArmed: boolean;
}

/** Pure dwell computation shared by UI and tests. */
export function computeArmingState(shownAtMs: number, nowMs: number): ArmingComputation {
  const elapsedMs = Math.max(0, nowMs - shownAtMs);
  const remainingMs = Math.max(0, APPROVAL_MIN_DWELL_MS - elapsedMs);
  const progressPct = Math.min(100, Math.round((elapsedMs / APPROVAL_MIN_DWELL_MS) * 100));
  return {
    elapsedMs,
    remainingMs,
    progressPct,
    isArmed: elapsedMs >= APPROVAL_MIN_DWELL_MS,
  };
}

/** Pure unlock gate enforcing 350 ms dwell, scroll-to-bottom, fresh TOCTOU, and expiration. */
export function canUnlockApproval(input: {
  isArmed: boolean;
  requiresScroll: boolean;
  scrolledToEnd: boolean;
  expired: boolean;
  toctouFresh?: boolean;
}): boolean {
  if (input.expired) return false;
  if (input.toctouFresh === false) return false;
  if (!input.isArmed) return false;
  if (input.requiresScroll && !input.scrolledToEnd) return false;
  return true;
}

export type ApprovalKeyOutcome =
  | { action: "blocked_enter_space"; reason: string }
  | { action: "deny" }
  | { action: "approve_f8" }
  | { action: "blocked_arming"; reason: string }
  | { action: "blocked_scroll"; reason: string }
  | { action: "blocked_toctou"; reason: string }
  | { action: "ignore" };

/**
 * Pure keyboard policy for the isolated Approval Popup:
 * - `Enter` and `Space` are ALWAYS blocked (never confirm accidentally)
 * - `Escape` ALWAYS denies immediately
 * - `F8` confirms once armed, TOCTOU-fresh, and scrolled to bottom when required
 */
export function evaluateApprovalKeyDown(input: {
  key: string;
  isArmed: boolean;
  requiresScroll: boolean;
  scrolledToEnd: boolean;
  expired: boolean;
  toctouFresh?: boolean;
}): ApprovalKeyOutcome {
  if (input.key === "Enter" || input.key === " " || input.key === "Spacebar") {
    return {
      action: "blocked_enter_space",
      reason: "Enter & Space are disabled for safety — click Allow Once or press physical F8.",
    };
  }
  if (input.key === "Escape") {
    return { action: "deny" };
  }
  if (input.key === "F8") {
    if (input.expired) {
      return { action: "deny" };
    }
    if (input.toctouFresh === false) {
      return {
        action: "blocked_toctou",
        reason: "Screen changed since challenge capture (TOCTOU stale) — deny and retry.",
      };
    }
    if (!input.isArmed) {
      return {
        action: "blocked_arming",
        reason: "Wait for the 350 ms anti-clickjacking bar to arm before pressing F8.",
      };
    }
    if (input.requiresScroll && !input.scrolledToEnd) {
      return {
        action: "blocked_scroll",
        reason: "Scroll to the bottom of the action details before approving.",
      };
    }
    return { action: "approve_f8" };
  }
  return { action: "ignore" };
}

function categoryBadgeStyle(category: ApprovalCategory): {
  bg: string;
  border: string;
  text: string;
} {
  switch (category) {
    case "DELETE":
    case "CREDENTIALS":
      return {
        bg: "rgba(239, 68, 68, 0.22)",
        border: "rgba(248, 113, 113, 0.65)",
        text: "#FCA5A5",
      };
    case "PAY":
    case "SHELL":
      return {
        bg: "rgba(245, 158, 11, 0.22)",
        border: "rgba(251, 191, 36, 0.7)",
        text: "#FDE68A",
      };
    default:
      return {
        bg: "rgba(249, 115, 22, 0.2)",
        border: "rgba(251, 146, 60, 0.65)",
        text: "#FDBA74",
      };
  }
}

export interface ApprovalPopupWindowProps {
  challenge: ActiveApprovalPayload | null;
  onResolve: (
    challengeId: string,
    approved: boolean,
    dwellMs: number,
    viaF8: boolean,
    scrolledToEnd: boolean
  ) => Promise<ResolveApprovalResult | void>;
  framelessWindow?: boolean;
}

export function ApprovalPopupWindow({
  challenge,
  onResolve,
  framelessWindow = true,
}: ApprovalPopupWindowProps) {
  const [mountShownAt, setMountShownAt] = useState<number>(() => Date.now());
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [scrolledToEnd, setScrolledToEnd] = useState(true);
  const [blockedNotice, setBlockedNotice] = useState<string | null>(null);
  const [armedPressStarted, setArmedPressStarted] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const submittingRef = useRef(false);
  const detailScrollRef = useRef<HTMLDivElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  // Reset dwell & scroll lock and focus dialog whenever a new challenge arrives.
  useEffect(() => {
    if (!challenge) return;
    const now = Date.now();
    setMountShownAt(now);
    setNowMs(now);
    setScrolledToEnd(!challenge.requires_scroll);
    setBlockedNotice(null);
    setArmedPressStarted(false);
    setSubmitting(false);
    submittingRef.current = false;
    dialogRef.current?.focus();
  }, [challenge?.challenge_id, challenge?.requires_scroll]);

  // Smoothly tick the 350 ms arming bar + expiry countdown.
  useEffect(() => {
    if (!challenge) return;
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 25);
    return () => window.clearInterval(timer);
  }, [challenge?.challenge_id]);

  // Auto-check scroll container if content fits without overflow.
  useEffect(() => {
    if (!challenge?.requires_scroll) return;
    const el = detailScrollRef.current;
    if (el && el.scrollHeight <= el.clientHeight + 4) {
      setScrolledToEnd(true);
    }
  }, [challenge?.challenge_id, challenge?.requires_scroll]);

  const arming = computeArmingState(mountShownAt, nowMs);
  // Use the broker's real expires_at_ms directly without artificial +5000 ms floor masking.
  const expiresAt = challenge ? challenge.expires_at_ms : mountShownAt + 30000;
  const secondsLeft = Math.max(0, Math.ceil((expiresAt - nowMs) / 1000));
  const expired = Boolean(challenge) && nowMs >= expiresAt;
  const unlocked = challenge
    ? canUnlockApproval({
        isArmed: arming.isArmed,
        requiresScroll: challenge.requires_scroll,
        scrolledToEnd,
        expired,
        toctouFresh: challenge.toctou_fresh,
      })
    : false;
  const clickApproveDisabled =
    !unlocked || Boolean(challenge?.require_f8_2fa) || submitting;

  const submitDecision = async (approved: boolean, viaF8: boolean) => {
    if (!challenge || submittingRef.current) return;
    submittingRef.current = true;
    setSubmitting(true);
    const dwellMs = Math.max(0, Date.now() - mountShownAt);
    try {
      await onResolve(challenge.challenge_id, approved, dwellMs, viaF8, scrolledToEnd);
    } catch (err) {
      submittingRef.current = false;
      setSubmitting(false);
      setBlockedNotice(err instanceof Error ? err.message : String(err));
    }
  };

  // Auto-deny on expiration (timeouts ALWAYS deny, never approve).
  useEffect(() => {
    if (challenge && expired && !submittingRef.current) {
      void submitDecision(false, false);
    }
  }, [challenge, expired]);

  // Hardware key handler: block Enter/Space, allow Esc deny and armed F8 confirm.
  useEffect(() => {
    if (!challenge) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const outcome = evaluateApprovalKeyDown({
        key: e.key,
        isArmed: arming.isArmed,
        requiresScroll: challenge.requires_scroll,
        scrolledToEnd,
        expired,
        toctouFresh: challenge.toctou_fresh,
      });
      if (outcome.action === "blocked_enter_space") {
        e.preventDefault();
        e.stopPropagation();
        setBlockedNotice(outcome.reason);
      } else if (outcome.action === "deny") {
        e.preventDefault();
        void submitDecision(false, false);
      } else if (outcome.action === "approve_f8") {
        e.preventDefault();
        void submitDecision(true, true);
      } else if (
        outcome.action === "blocked_arming" ||
        outcome.action === "blocked_scroll" ||
        outcome.action === "blocked_toctou"
      ) {
        e.preventDefault();
        setBlockedNotice(outcome.reason);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [challenge, arming.isArmed, scrolledToEnd, expired]);

  if (!challenge) {
    return (
      <div
        className={`flex items-center justify-center p-4 text-amber-100 ${
          framelessWindow ? "h-screen w-screen bg-transparent" : ""
        }`}
      >
        <div className="lg-approval-card w-full max-w-[496px] rounded-3xl p-6 text-center space-y-2">
          <ShieldCheck className="h-8 w-8 text-amber-400 mx-auto" />
          <div className="text-sm font-semibold">No Pending Security Confirmation</div>
          <p className="text-xs text-amber-200/70">
            Symbiosis automatically pops a confirmation window whenever an action involves
            Delete, Pay, Shell, Credentials, or your selected confirmation categories.
          </p>
        </div>
      </div>
    );
  }

  const badge = categoryBadgeStyle(challenge.category);
  const captureExcluded = challenge.capture_excluded === true;

  const card = (
    <div
      ref={dialogRef}
      tabIndex={-1}
      role="alertdialog"
      aria-modal="true"
      aria-label="Symbiosis Physical Security Confirmation"
      className="lg-approval-card flex max-h-[calc(100vh-16px)] w-full max-w-[496px] flex-col rounded-3xl p-5 text-amber-50 select-none outline-none"
    >
      <div className="space-y-4 overflow-y-auto pr-0.5">
        {/* Top Security Header */}
        <div
          data-tauri-drag-region={framelessWindow ? "" : undefined}
          className="flex items-start justify-between gap-3"
        >
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br from-amber-500/35 to-rose-600/45 border border-amber-400/50">
              <ShieldAlert className="h-5 w-5 text-amber-300" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  className="rounded-md px-2 py-0.5 text-[11px] font-bold tracking-wider"
                  style={{
                    backgroundColor: badge.bg,
                    border: `1px solid ${badge.border}`,
                    color: badge.text,
                  }}
                >
                  {challenge.category}
                </span>
                <span className="rounded-full bg-rose-500/20 border border-rose-400/35 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-rose-200">
                  {challenge.risk_tier}
                </span>
                {challenge.is_test && (
                  <span className="rounded-full bg-sky-500/20 border border-sky-400/35 px-2 py-0.5 text-[10px] font-semibold text-sky-200">
                    Test Simulation
                  </span>
                )}
              </div>
              <h1 className="mt-1 text-sm font-semibold tracking-tight text-amber-50">
                Confirm Sensitive Action
              </h1>
            </div>
          </div>

          <div className="flex flex-col items-end gap-1 shrink-0">
            {captureExcluded ? (
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 border border-emerald-400/35 px-2 py-0.5 text-[10px] font-medium text-emerald-300">
                <EyeOff className="h-3 w-3" />
                Capture Excluded
              </span>
            ) : (
              <span
                className="inline-flex items-center gap-1 rounded-full bg-amber-500/20 border border-amber-400/45 px-2 py-0.5 text-[10px] font-medium text-amber-200"
                title="OS window capture-exclusion is unavailable on Linux GTK3/Wayland"
              >
                <AlertTriangle className="h-3 w-3 text-amber-300" />
                Capture Exclusion Unavailable
              </span>
            )}
            <span className="font-mono text-[10px] text-amber-200/70">
              Expires in {secondsLeft}s
            </span>
          </div>
        </div>

        {/* Target App, Bounds & TOCTOU Screen-Freshness Row */}
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div className="rounded-xl border border-amber-400/20 bg-black/35 px-3 py-2 text-xs">
            <div className="text-[10px] uppercase tracking-wider text-amber-300/70">
              Target App &amp; Bounds
            </div>
            <div className="mt-0.5 font-semibold text-amber-50 truncate">
              {challenge.target_app}
            </div>
            <div className="font-mono text-[10px] text-amber-200/65">
              ({challenge.target_bounds.x}, {challenge.target_bounds.y}) ·{" "}
              {challenge.target_bounds.width}×{challenge.target_bounds.height}px
            </div>
          </div>

          <div className="rounded-xl border border-amber-400/20 bg-black/35 px-3 py-2 text-xs">
            <div className="text-[10px] uppercase tracking-wider text-amber-300/70">
              TOCTOU Screen Freshness
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 font-semibold">
              {challenge.toctou_fresh ? (
                <>
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
                  <span className="text-emerald-300">Verified Fresh</span>
                </>
              ) : (
                <>
                  <AlertTriangle className="h-3.5 w-3.5 text-rose-400 shrink-0" />
                  <span className="text-rose-300">Screen Changed!</span>
                </>
              )}
            </div>
            <div className="font-mono text-[10px] text-amber-200/65">
              Pixel drift {challenge.toctou_diff_pct.toFixed(1)}% (max 2.0%)
            </div>
          </div>
        </div>

        {/* Action Details (Scroll-to-Bottom Enforced for Long Payloads) */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-semibold text-amber-200/85">Action Summary</span>
            {challenge.requires_scroll && (
              <span
                className={`font-medium ${
                  scrolledToEnd ? "text-emerald-300" : "text-amber-300 animate-pulse"
                }`}
              >
                {scrolledToEnd ? "Scrolled to bottom ✓" : "Scroll to bottom to unlock ↓"}
              </span>
            )}
          </div>
          <div
            ref={detailScrollRef}
            onScroll={(e) => {
              const el = e.currentTarget;
              if (el.scrollTop + el.clientHeight >= el.scrollHeight - 4) {
                setScrolledToEnd(true);
              }
            }}
            className="max-h-24 overflow-y-auto rounded-xl border border-amber-500/25 bg-black/50 p-3 text-xs leading-relaxed text-amber-50 whitespace-pre-wrap font-mono"
          >
            {challenge.summary}
          </div>
        </div>

        {/* 350 ms Anti-Clickjacking Arming Bar */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="flex items-center gap-1.5 font-medium text-amber-200/90">
              <Lock className="h-3 w-3 text-amber-400" />
              {!challenge.toctou_fresh
                ? "Blocked — Screen Changed (TOCTOU Stale)"
                : arming.isArmed
                  ? challenge.require_f8_2fa
                    ? "Armed — Press physical F8 / Fn+F8 to confirm"
                    : "Armed — Ready for Physical Confirmation"
                  : `Anti-clickjacking dwell: ${arming.remainingMs} ms remaining`}
            </span>
            <span className="font-mono text-[10px] text-amber-200/75">
              {Math.min(arming.elapsedMs, APPROVAL_MIN_DWELL_MS)} / {APPROVAL_MIN_DWELL_MS} ms
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-white/10">
            <div
              className="h-full rounded-full transition-all duration-75"
              style={{
                width: `${arming.progressPct}%`,
                background: !challenge.toctou_fresh
                  ? "linear-gradient(90deg, #F43F5E, #EF4444)"
                  : arming.isArmed
                    ? "linear-gradient(90deg, #10B981, #34D399)"
                    : "linear-gradient(90deg, #F59E0B, #EF4444)",
              }}
            />
          </div>
        </div>

        {/* Anti-Accidental-Typing & Blocked Key Notice */}
        {blockedNotice ? (
          <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-[11px] text-rose-200">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
            <span>{blockedNotice}</span>
          </div>
        ) : (
          <div className="flex items-center gap-2 text-[11px] text-amber-200/65">
            <Keyboard className="h-3.5 w-3.5 shrink-0 text-amber-400/80" />
            <span>
              <code>Enter</code> &amp; <code>Space</code> are ignored so accidental typing can never
              approve.{" "}
              {challenge.require_f8_2fa ? (
                <>
                  This high-impact action requires physical <strong>F8 / Fn+F8</strong> (click
                  disabled), or <strong>Esc</strong> to deny.
                </>
              ) : (
                <>
                  Click <strong>Allow Once</strong>, press <strong>F8</strong>, or{" "}
                  <strong>Esc</strong> to deny.
                </>
              )}
            </span>
          </div>
        )}
      </div>

      {/* Sticky Action Buttons — never clipped */}
      <div className="mt-4 flex shrink-0 items-center justify-between gap-2.5 border-t border-amber-400/15 pt-3">
        <button
          type="button"
          disabled={submitting}
          onClick={() => void submitDecision(false, false)}
          className="flex flex-1 items-center justify-center gap-1.5 rounded-xl border border-white/15 bg-white/10 px-4 py-2.5 text-xs font-semibold text-zinc-100 transition hover:bg-rose-500/25 hover:border-rose-400/50"
        >
          <X className="h-3.5 w-3.5" />
          Deny (Esc)
        </button>

        <button
          type="button"
          disabled={clickApproveDisabled}
          onPointerDown={() => {
            if (!clickApproveDisabled) setArmedPressStarted(true);
          }}
          onPointerUp={() => {
            if (!clickApproveDisabled && armedPressStarted) {
              setArmedPressStarted(false);
              void submitDecision(true, false);
            }
          }}
          onPointerLeave={() => setArmedPressStarted(false)}
          onClick={(e) => {
            // Physical pointer clicks are submitted exclusively on onPointerUp above
            // to prevent double-submit races; block keyboard Enter/Space detail === 0.
            if (e.detail === 0) {
              e.preventDefault();
              setBlockedNotice(
                "Enter & Space are disabled for safety — click Allow Once or press physical F8."
              );
            }
          }}
          className="flex flex-[1.4] items-center justify-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-bold transition disabled:cursor-not-allowed disabled:opacity-45"
          style={{
            background:
              !clickApproveDisabled
                ? "linear-gradient(135deg, #F59E0B, #EA580C)"
                : "rgba(245, 158, 11, 0.22)",
            color: !clickApproveDisabled ? "#1A0E04" : "#FDE68A",
            boxShadow: !clickApproveDisabled
              ? "0 0 22px -4px rgba(245, 158, 11, 0.7)"
              : undefined,
          }}
        >
          <ShieldCheck className="h-4 w-4" />
          {!challenge.toctou_fresh
            ? "Screen Changed — Deny"
            : !arming.isArmed
              ? `Arming… (${arming.remainingMs}ms)`
              : challenge.requires_scroll && !scrolledToEnd
                ? "Scroll Details First"
                : challenge.require_f8_2fa
                  ? "Press F8 / Fn+F8 Only"
                  : "Allow Once (or F8)"}
        </button>
      </div>
    </div>
  );

  if (framelessWindow) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-transparent p-2">
        {card}
      </div>
    );
  }

  return card;
}
