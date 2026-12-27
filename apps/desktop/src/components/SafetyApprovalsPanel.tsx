import { useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  ExternalLink,
  Eye,
  Hand,
  Lock,
  PlayCircle,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type {
  ApprovalCategory,
  OperatingMode,
  PendingApprovalView,
  PendingApprovalsResponse,
  ResolveApprovalResult,
  SafetySettings,
  SafetySettingsPatch,
} from "../types";

export interface SafetyModeOption {
  id: OperatingMode;
  title: string;
  badge?: string;
  description: string;
}

export const SAFETY_MODES: SafetyModeOption[] = [
  {
    id: "hands_free_auto",
    title: "Hands-Free Auto",
    badge: "Recommended for Voice",
    description:
      "Standard clicks, typing, scrolling, and opening apps run automatically; clickable popup ONLY for Delete · Pay · Shell · Credentials.",
  },
  {
    id: "confirm_risky",
    title: "Confirm Risky",
    description:
      "Runs standard navigation automatically, and also confirms outbound messages/sends and system settings.",
  },
  {
    id: "assist",
    title: "Guide Only",
    description:
      "Draws glowing Liquid Glass pointers and hints on screen without clicking or typing.",
  },
  {
    id: "observe",
    title: "Dry-Run",
    description: "Previews planned actions and safety verdicts without executing any input.",
  },
];

export const LOCKED_SAFETY_CATEGORIES: {
  id: "delete" | "pay" | "shell" | "credentials";
  label: string;
  detail: string;
}[] = [
  {
    id: "delete",
    label: "Delete",
    detail: "Permanent file, email, or record deletion",
  },
  {
    id: "pay",
    label: "Pay",
    detail: "Checkout, invoices, wire transfers, or billing changes",
  },
  {
    id: "shell",
    label: "Shell",
    detail: "Terminal commands, scripts, or elevated sudo execution",
  },
  {
    id: "credentials",
    label: "Credentials",
    detail: "Passwords, keychains, SSH keys, and OAuth tokens",
  },
];

/** Pure helper applying a mode change while guaranteeing locked protections remain true. */
export function applySafetyModeSelection(
  current: SafetySettings,
  nextMode: OperatingMode
): SafetySettings {
  return {
    ...current,
    mode: nextMode,
    locked_protections: {
      delete: true,
      pay: true,
      shell: true,
      credentials: true,
    },
  };
}

interface SafetyApprovalsPanelProps {
  settings: SafetySettings;
  approvals: PendingApprovalsResponse;
  lastResolution: ResolveApprovalResult | null;
  onUpdateSettings: (patch: SafetySettingsPatch) => Promise<void>;
  onTriggerTestApproval: (category: ApprovalCategory) => Promise<void>;
  onOpenPendingApproval: (item: PendingApprovalView) => Promise<void>;
  isLight: boolean;
}

export function SafetyApprovalsPanel({
  settings,
  approvals,
  lastResolution,
  onUpdateSettings,
  onTriggerTestApproval,
  onOpenPendingApproval,
  isLight,
}: SafetyApprovalsPanelProps) {
  const [testCategory, setTestCategory] = useState<ApprovalCategory>("PAY");
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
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
  const amberText = isLight ? "text-amber-800" : "text-amber-300";
  const amberTitle = isLight ? "text-amber-700" : "text-amber-400";
  const lockedItemBg = isLight
    ? "border-amber-600/25 bg-amber-500/10"
    : "border-amber-500/20 bg-black/15";

  const flash = (kind: "ok" | "err", text: string) => {
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    setSavedNotice({ kind, text });
    noticeTimerRef.current = window.setTimeout(() => {
      noticeTimerRef.current = null;
      setSavedNotice(null);
    }, 3600);
  };

  const handlePatch = async (patch: SafetySettingsPatch, label: string) => {
    setSaving(true);
    try {
      await onUpdateSettings(patch);
      flash("ok", label);
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleTestPopup = async () => {
    try {
      await onTriggerTestApproval(testCategory);
      flash("ok", `Opened test Approval Popup (${testCategory})`);
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Shield className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
            Safety &amp; Approvals
          </h2>
          <p className={`text-sm ${muted}`}>
            Choose how hands-free Symbiosis should be when you talk, customize optional
            confirmations, and test the real clickable Approval Popup window anytime.
          </p>
        </div>

        {savedNotice && (
          <span
            role="status"
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium ${
              savedNotice.kind === "err"
                ? isLight
                  ? "bg-rose-500/15 text-rose-700"
                  : "bg-rose-500/15 text-rose-300"
                : ""
            }`}
            style={
              savedNotice.kind === "ok"
                ? {
                    backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                    color: "var(--lg-accent-ink)",
                  }
                : undefined
            }
          >
            {savedNotice.kind === "ok" ? (
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            )}
            {savedNotice.text}
          </span>
        )}
      </div>

      {/* Section 1: Interactive Operating Mode Cards */}
      <div className="space-y-2.5">
        <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
          Autonomy Mode (Click to Switch)
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {SAFETY_MODES.map((opt) => {
            const active = settings.mode === opt.id;
            const Icon =
              opt.id === "hands_free_auto"
                ? Sparkles
                : opt.id === "confirm_risky"
                  ? ShieldCheck
                  : opt.id === "assist"
                    ? Hand
                    : Eye;
            return (
              <button
                key={opt.id}
                type="button"
                disabled={saving}
                onClick={() => void handlePatch({ mode: opt.id }, `Switched to ${opt.title}`)}
                className={`rounded-2xl border p-4 text-left transition space-y-2 ${cardBg}`}
                style={
                  active
                    ? {
                        borderColor: "var(--lg-accent)",
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.12)",
                        boxShadow: "0 0 0 1px var(--lg-accent)",
                      }
                    : undefined
                }
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon
                      className="h-4 w-4 shrink-0"
                      style={{ color: active ? "var(--lg-accent-ink)" : undefined }}
                    />
                    <span className="text-sm font-semibold">{opt.title}</span>
                  </div>
                  {opt.badge ? (
                    <span
                      className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                      style={{
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                        color: "var(--lg-accent-ink)",
                      }}
                    >
                      {opt.badge}
                    </span>
                  ) : active ? (
                    <span
                      className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                      style={{
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                        color: "var(--lg-accent-ink)",
                      }}
                    >
                      Active
                    </span>
                  ) : null}
                </div>
                <p className={`text-xs leading-relaxed ${muted}`}>{opt.description}</p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Section 2: Editable Optional Confirmations + Locked Protections */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Editable toggles */}
        <div className={`rounded-2xl border p-4 space-y-3 ${cardBg}`}>
          <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
            Optional Confirmations (Editable)
          </div>
          <p className={`text-xs ${muted}`}>
            Toggle extra prompts on or off to match your workflow.
          </p>

          <ToggleRow
            label="Confirm outbound messages & emails"
            detail="Show approval popup before clicking Send in Mail, Slack, or chat apps."
            checked={settings.confirm_outbound_messages}
            disabled={saving}
            muted={muted}
            onToggle={(next) =>
              void handlePatch(
                { confirm_outbound_messages: next },
                next
                  ? "Outbound messages will ask for confirmation"
                  : "Outbound messages set to hands-free"
              )
            }
          />

          <ToggleRow
            label="Confirm new external recipients"
            detail="Ask before messaging or sharing files with someone you have not contacted before."
            checked={settings.confirm_new_recipients}
            disabled={saving}
            muted={muted}
            onToggle={(next) =>
              void handlePatch(
                { confirm_new_recipients: next },
                next
                  ? "New external recipients will ask for confirmation"
                  : "New recipient confirmation disabled"
              )
            }
          />

          <ToggleRow
            label="Confirm system settings changes"
            detail="Prompt before toggling OS firewall, display, or network preferences."
            checked={settings.confirm_system_settings}
            disabled={saving}
            muted={muted}
            onToggle={(next) =>
              void handlePatch(
                { confirm_system_settings: next },
                next
                  ? "System settings will ask for confirmation"
                  : "System settings set to hands-free"
              )
            }
          />
        </div>

        {/* Locked Always-Protected Invariants */}
        <div
          className={`rounded-2xl border p-4 space-y-3 ${
            isLight
              ? "border-amber-600/30 bg-amber-500/10"
              : "border-amber-500/25 bg-amber-500/[0.06]"
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className={`flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider ${amberTitle}`}>
              <Lock className="h-3.5 w-3.5" />
              Always Protected (Non-Negotiable)
            </div>
            <span className={`rounded-full bg-amber-500/20 px-2 py-0.5 text-[10px] font-semibold ${amberText}`}>
              Locked On
            </span>
          </div>
          <p className={`text-xs ${muted}`}>
            Even in <strong>Hands-Free Auto</strong>, these four high-impact categories always
            open the isolated Approval Popup with a 350 ms anti-clickjacking dwell.
          </p>

          <div className="space-y-2">
            {LOCKED_SAFETY_CATEGORIES.map((cat) => (
              <div
                key={cat.id}
                className={`flex items-center justify-between gap-3 rounded-xl border px-3 py-2 text-xs ${lockedItemBg}`}
              >
                <div className="min-w-0">
                  <div className="font-semibold flex items-center gap-1.5">
                    <ShieldAlert className={`h-3.5 w-3.5 shrink-0 ${amberTitle}`} />
                    <span>{cat.label}</span>
                  </div>
                  <div className={`text-[11px] truncate ${muted}`}>{cat.detail}</div>
                </div>
                <span className={`inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[10px] font-semibold shrink-0 ${amberText}`}>
                  <Lock className="h-2.5 w-2.5" />
                  Always Protected
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Section 3: Live Test Approval Popup Launcher */}
      <div className={`rounded-2xl border p-4 space-y-3 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="text-sm font-semibold flex items-center gap-2">
              <PlayCircle className="h-4 w-4 text-amber-400" />
              Test the Real Clickable Approval Popup
            </div>
            <p className={`text-xs ${muted}`}>
              Try the capture-excluded Liquid Glass confirmation window live — watch the 350 ms
              arming bar unlock, verify Enter/Space are blocked, and click{" "}
              <strong>Allow Once</strong>, press <strong>F8</strong>, or <strong>Deny</strong>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Test approval category"
              value={testCategory}
              onChange={(e) => setTestCategory(e.target.value as ApprovalCategory)}
              className={`rounded-xl border px-3 py-2 text-xs font-medium outline-none ${
                isLight
                  ? "bg-white/80 border-slate-900/15 text-slate-900"
                  : "bg-black/30 border-white/15 text-zinc-100"
              }`}
            >
              <option value="PAY">PAY ($125 Invoice)</option>
              <option value="DELETE">DELETE (14 Files)</option>
              <option value="SHELL">SHELL (Scroll + Sudo)</option>
              <option value="SEND">SEND (External Email)</option>
            </select>

            <button
              type="button"
              onClick={() => void handleTestPopup()}
              className="flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-bold transition shadow-sm"
              style={{
                background: "linear-gradient(135deg, #F59E0B, #EA580C)",
                color: "#1A0E04",
              }}
            >
              <ExternalLink className="h-3.5 w-3.5" />
              Test Approval Popup
            </button>
          </div>
        </div>

        {lastResolution && (
          <div
            className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs ${
              lastResolution.approved
                ? isLight
                  ? "border-emerald-600/30 bg-emerald-500/15 text-emerald-800"
                  : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                : isLight
                  ? "border-rose-600/30 bg-rose-500/15 text-rose-800"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-300"
            }`}
          >
            <span className="font-medium">Last Popup Result: {lastResolution.message}</span>
            <span className="font-mono text-[10px] opacity-80">
              dwell={lastResolution.dwell_ms}ms
            </span>
          </div>
        )}
      </div>

      {/* Section 4: Live Pending Approvals Queue with "Open Approval Window" */}
      <div className={`rounded-2xl border p-4 space-y-3 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="font-semibold flex items-center gap-1.5">
            <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
            Pending Approvals Queue ({approvals.pending.length})
          </span>
          <span className="rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[10px] font-medium text-amber-400">
            Studio cannot self-approve — opens isolated window
          </span>
        </div>
        <p className={`text-xs ${muted}`}>
          For security, this settings window never clicks Approve itself. Click{" "}
          <strong>Open Approval Window</strong> on any pending action to confirm physically inside
          the capture-excluded popup.
        </p>

        {approvals.pending.length === 0 ? (
          <div className={`text-xs italic ${muted}`}>
            No pending approvals right now. Run a risky action or click &ldquo;Test Approval
            Popup&rdquo; above.
          </div>
        ) : (
          <div className="space-y-2">
            {approvals.pending.map((item) => (
              <div
                key={item.action_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/25 bg-amber-500/5 p-3 text-xs"
              >
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">{item.summary}</span>
                    <span className="font-mono text-[10px] opacity-70">{item.action_id}</span>
                  </div>
                  <div className={muted}>
                    Window: <code className="font-mono">{item.target_window_id}</code>
                    {item.requires_scroll ? " · Scroll required" : ""}
                    {item.require_f8_2fa ? " · F8 2FA required" : ""}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => void onOpenPendingApproval(item)}
                  className={`flex items-center gap-1.5 rounded-xl border border-amber-500/50 bg-amber-500/20 px-3 py-1.5 text-xs font-semibold hover:bg-amber-500/30 transition shrink-0 ${amberText}`}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Open Approval Window
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function ToggleRow({
  label,
  detail,
  checked,
  disabled,
  muted,
  onToggle,
}: {
  label: string;
  detail: string;
  checked: boolean;
  disabled: boolean;
  muted: string;
  onToggle: (next: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border border-current/10 px-3 py-2.5">
      <div className="min-w-0">
        <div className="text-xs font-semibold">{label}</div>
        <div className={`text-[11px] ${muted}`}>{detail}</div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        onClick={() => onToggle(!checked)}
        className="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors duration-200 focus:outline-none"
        style={{
          backgroundColor: checked ? "var(--lg-accent)" : "rgba(148, 163, 184, 0.35)",
        }}
      >
        <span
          className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform duration-200 ${
            checked ? "translate-x-6" : "translate-x-1"
          }`}
        />
      </button>
    </div>
  );
}
