import { useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Mic,
  Palette,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { LIQUID_GLASS_PRESETS } from "../theme";
import type {
  OnboardingState,
  OperatingMode,
  ProviderKind,
  System1DeciderTier,
  ThemePresetId,
  ThemeSpec,
  VoicePipelineChoice,
} from "../types";
import { DynamicIslandWindow } from "./DynamicIslandWindow";

export const ONBOARDING_STORAGE_KEY = "symbiosis.studio.onboarding.v1";

export const DEFAULT_ONBOARDING_STATE: OnboardingState = {
  completed: false,
  currentStep: 0,
  plannerKind: "open_router_zdr",
  deciderTier: "gemini_decision2",
  cliBridgeOptIn: false,
  voicePipeline: "hybrid_local",
  operatingMode: "hands_free_auto",
  themePreset: "obsidian_glass",
  customAccentHex: "#34D399",
};

const VALID_PLANNER_KINDS: ProviderKind[] = [
  "open_router_zdr",
  "open_ai",
  "anthropic",
  "gemini",
  "ollama",
  "vllm",
  "cli_bridge",
];
const VALID_DECIDER_TIERS: System1DeciderTier[] = [
  "jev",
  "gemini_decision2",
  "open_ai_luna",
  "ollama_logprobs",
  "local_nemotron8b",
];
const VALID_MODES: OperatingMode[] = [
  "hands_free_auto",
  "confirm_risky",
  "assist",
  "observe",
];
const VALID_VOICE: VoicePipelineChoice[] = ["hybrid_local", "cloud_live_ws"];
const VALID_PRESETS: ThemePresetId[] = [
  "clear_liquid",
  "obsidian_glass",
  "aurora",
  "solar",
  "midnight",
  "custom",
];

/** Loads persisted onboarding progress safely from a Storage-compatible store. */
export function loadOnboardingState(storage?: Pick<Storage, "getItem"> | null): OnboardingState {
  const store = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
  if (!store) return { ...DEFAULT_ONBOARDING_STATE };
  try {
    const raw = store.getItem(ONBOARDING_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_ONBOARDING_STATE };
    const parsed = JSON.parse(raw) as Partial<OnboardingState>;
    if (!parsed || typeof parsed !== "object") return { ...DEFAULT_ONBOARDING_STATE };

    const step =
      typeof parsed.currentStep === "number" && Number.isFinite(parsed.currentStep)
        ? Math.max(0, Math.min(3, Math.floor(parsed.currentStep)))
        : 0;
    const plannerKind = VALID_PLANNER_KINDS.includes(parsed.plannerKind as ProviderKind)
      ? (parsed.plannerKind as ProviderKind)
      : DEFAULT_ONBOARDING_STATE.plannerKind;
    const deciderTier = VALID_DECIDER_TIERS.includes(parsed.deciderTier as System1DeciderTier)
      ? (parsed.deciderTier as System1DeciderTier)
      : DEFAULT_ONBOARDING_STATE.deciderTier;
    const operatingMode = VALID_MODES.includes(parsed.operatingMode as OperatingMode)
      ? (parsed.operatingMode as OperatingMode)
      : DEFAULT_ONBOARDING_STATE.operatingMode;
    const voicePipeline = VALID_VOICE.includes(parsed.voicePipeline as VoicePipelineChoice)
      ? (parsed.voicePipeline as VoicePipelineChoice)
      : DEFAULT_ONBOARDING_STATE.voicePipeline;
    const themePreset = VALID_PRESETS.includes(parsed.themePreset as ThemePresetId)
      ? (parsed.themePreset as ThemePresetId)
      : DEFAULT_ONBOARDING_STATE.themePreset;
    const customAccentHex =
      typeof parsed.customAccentHex === "string" && /^#[0-9a-fA-F]{6}$/.test(parsed.customAccentHex)
        ? parsed.customAccentHex.toUpperCase()
        : DEFAULT_ONBOARDING_STATE.customAccentHex;

    return {
      completed: Boolean(parsed.completed),
      currentStep: step,
      plannerKind,
      deciderTier,
      cliBridgeOptIn: Boolean(parsed.cliBridgeOptIn),
      voicePipeline,
      operatingMode,
      themePreset,
      customAccentHex,
    };
  } catch {
    return { ...DEFAULT_ONBOARDING_STATE };
  }
}

/** Saves onboarding progress safely to a Storage-compatible store. */
export function saveOnboardingState(
  state: OnboardingState,
  storage?: Pick<Storage, "setItem"> | null
): void {
  const store = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
  if (!store) return;
  try {
    store.setItem(ONBOARDING_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // ignore storage quota / privacy errors
  }
}

/** Resets persisted onboarding progress so the wizard can be re-run cleanly. */
export function resetOnboardingState(storage?: Pick<Storage, "removeItem"> | null): OnboardingState {
  const store = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
  if (store) {
    try {
      store.removeItem(ONBOARDING_STORAGE_KEY);
    } catch {
      // ignore
    }
  }
  return { ...DEFAULT_ONBOARDING_STATE };
}

interface OnboardingWizardProps {
  open: boolean;
  initialState: OnboardingState;
  currentTheme: ThemeSpec;
  onPreviewTheme: (theme: ThemeSpec) => void;
  onComplete: (result: OnboardingState, chosenTheme: ThemeSpec) => void;
  onDismiss: () => void;
  isLight: boolean;
}

const STEPS = [
  { title: "Welcome & Privacy", icon: ShieldCheck },
  { title: "Provider & Decider", icon: Cpu },
  { title: "Voice & Safety", icon: Mic },
  { title: "Liquid Glass & Island", icon: Palette },
];

export function OnboardingWizard({
  open,
  initialState,
  currentTheme,
  onPreviewTheme,
  onComplete,
  onDismiss,
  isLight,
}: OnboardingWizardProps) {
  const [state, setState] = useState<OnboardingState>(() => ({
    ...initialState,
    currentStep: initialState.completed ? 0 : initialState.currentStep,
  }));
  const [previewTheme, setPreviewTheme] = useState<ThemeSpec>(currentTheme);
  const preOpenThemeRef = useRef<ThemeSpec>(currentTheme);
  const wasOpenRef = useRef(false);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  // Reset step to 0, sync previewTheme, and snapshot pre-open theme whenever modal opens.
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      preOpenThemeRef.current = currentTheme;
      setPreviewTheme(currentTheme);
      setState({
        ...initialState,
        currentStep: 0,
      });
      dialogRef.current?.focus();
    }
    wasOpenRef.current = open;
  }, [open, currentTheme, initialState]);

  const handleDismissAndRestore = () => {
    onPreviewTheme(preOpenThemeRef.current);
    onDismiss();
  };

  // Support Escape key dismissal while modal is open.
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onPreviewTheme(preOpenThemeRef.current);
        onDismiss();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onPreviewTheme, onDismiss]);

  if (!open) return null;

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.04] border-white/10";

  const update = (patch: Partial<OnboardingState>) => {
    setState((prev) => {
      const next = { ...prev, ...patch };
      saveOnboardingState(next);
      return next;
    });
  };

  const applyPreset = (preset: ThemeSpec) => {
    setPreviewTheme(preset);
    onPreviewTheme(preset);
    update({ themePreset: preset.preset, customAccentHex: preset.accentHex });
  };

  const applyCustomAccent = (hex: string) => {
    const upper = hex.toUpperCase();
    const next: ThemeSpec = {
      ...previewTheme,
      preset: "custom",
      label: "Custom Liquid",
      accentHex: upper,
    };
    setPreviewTheme(next);
    onPreviewTheme(next);
    update({ themePreset: "custom", customAccentHex: upper });
  };

  const finish = () => {
    const finalState: OnboardingState = { ...state, completed: true, currentStep: 3 };
    saveOnboardingState(finalState);
    onComplete(finalState, previewTheme);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-md p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Symbiosis First-Run Setup Wizard"
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="lg-glass w-full max-w-2xl rounded-3xl p-6 sm:p-7 space-y-6 max-h-[92vh] overflow-y-auto outline-none"
      >
        {/* Header + Step Pills */}
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1">
            <div
              className="flex items-center gap-2 text-xs font-semibold uppercase tracking-widest"
              style={{ color: "var(--lg-accent-ink)" }}
            >
              <Sparkles className="h-3.5 w-3.5" />
              Symbiosis Quick Setup ({state.currentStep + 1} / {STEPS.length})
            </div>
            <h2 className="text-xl font-semibold tracking-tight">
              {STEPS[state.currentStep]?.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={handleDismissAndRestore}
            aria-label="Close setup wizard"
            className="rounded-full p-1.5 opacity-70 hover:opacity-100 transition"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Step Indicator Bar */}
        <div className="grid grid-cols-4 gap-2">
          {STEPS.map((step, idx) => {
            const Icon = step.icon;
            const active = idx === state.currentStep;
            const done = idx < state.currentStep;
            return (
              <button
                key={step.title}
                type="button"
                onClick={() => update({ currentStep: idx })}
                className={`flex items-center gap-1.5 rounded-xl border px-2.5 py-2 text-[11px] font-medium transition text-left ${cardBg}`}
                style={
                  active
                    ? {
                        borderColor: "var(--lg-accent)",
                        color: "var(--lg-accent-ink)",
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.12)",
                      }
                    : done
                      ? { borderColor: "rgba(var(--lg-accent-rgb), 0.35)" }
                      : undefined
                }
              >
                <Icon className="h-3.5 w-3.5 shrink-0" />
                <span className="truncate">{step.title}</span>
              </button>
            );
          })}
        </div>

        {/* Step 1: Welcome & Privacy Promise */}
        {state.currentStep === 0 && (
          <div className="space-y-4">
            <p className={`text-sm leading-relaxed ${muted}`}>
              Symbiosis gives you hands-free voice and screen control with deterministic local safety
              boundaries. Privileged actions stay behind the broker-isolated{" "}
              <code>symbiosis-approval</code> process with live server-side TOCTOU checks.
            </p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <FeatureTile
                title="Foreground Voice-First + BG Bonus"
                detail="Primary hands-free foreground control across Linux, macOS, and Windows with opportunistic background acting."
                cardBg={cardBg}
                muted={muted}
              />
              <FeatureTile
                title="Hands-Free Auto Default"
                detail="Standard navigation runs smoothly; Delete, Pay, Shell, and Credentials always require physical confirmation."
                cardBg={cardBg}
                muted={muted}
              />
              <FeatureTile
                title="Zero Telemetry & Local Redaction"
                detail="No analytics phone-home. Password boxes are blacked out (+4px) before any frame leaves your machine."
                cardBg={cardBg}
                muted={muted}
              />
              <FeatureTile
                title="<5ms Hardware Preemption"
                detail="Move your mouse or tap Esc×2 at any moment to halt actions immediately and return control to you."
                cardBg={cardBg}
                muted={muted}
              />
            </div>
          </div>
        )}

        {/* Step 2: Choose Provider & System-1 Decider */}
        {state.currentStep === 1 && (
          <div className="space-y-5">
            <div className="space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
                Primary Planner Provider
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {[
                  {
                    id: "open_router_zdr" as ProviderKind,
                    label: "BYOK Cloud (ZDR)",
                    detail: "OpenRouter ZDR, OpenAI, Anthropic, or Gemini with OS keyring storage.",
                    cliOptIn: false,
                  },
                  {
                    id: "ollama" as ProviderKind,
                    label: "Local Ollama / vLLM",
                    detail: "100% local loopback inference with zero external API egress.",
                    cliOptIn: false,
                  },
                  {
                    id: "cli_bridge" as ProviderKind,
                    label: "Signed-In CLI Bridge",
                    detail: "Use agy / codex / acp (or opt-in claude) with built-in tools & MCP disabled.",
                    cliOptIn: true,
                  },
                ].map((opt) => {
                  const selected = state.plannerKind === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => update({ plannerKind: opt.id, cliBridgeOptIn: opt.cliOptIn })}
                      className={`rounded-xl border p-3.5 text-left transition space-y-1 ${cardBg}`}
                      style={
                        selected
                          ? {
                              borderColor: "var(--lg-accent)",
                              backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
                            }
                          : undefined
                      }
                    >
                      <div className="text-xs font-semibold">{opt.label}</div>
                      <p className={`text-[11px] leading-snug ${muted}`}>{opt.detail}</p>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
                System-1 Fast Decider (1-Token Logprobs)
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                {[
                  {
                    id: "gemini_decision2" as System1DeciderTier,
                    label: "Gemini 2.5 Flash-Lite (Default)",
                    detail: "Default cloud System-1 logprobs classifier with bias cancellation.",
                  },
                  {
                    id: "ollama_logprobs" as System1DeciderTier,
                    label: "Local Ollama Logprobs",
                    detail: "Private local single-token logit ranking fallback on your own GPU.",
                  },
                  {
                    id: "jev" as System1DeciderTier,
                    label: "Custom Decision URL (Opt-In)",
                    detail: "Specialized decision endpoints when explicitly configured.",
                  },
                ].map((opt) => {
                  const selected = state.deciderTier === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => update({ deciderTier: opt.id })}
                      className={`rounded-xl border p-3.5 text-left transition space-y-1 ${cardBg}`}
                      style={
                        selected
                          ? {
                              borderColor: "var(--lg-accent)",
                              backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
                            }
                          : undefined
                      }
                    >
                      <div className="text-xs font-semibold">{opt.label}</div>
                      <p className={`text-[11px] leading-snug ${muted}`}>{opt.detail}</p>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* Step 3: Voice & Safety Setup */}
        {state.currentStep === 2 && (
          <div className="space-y-5">
            <div className="space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
                Voice Pipeline
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                {[
                  {
                    id: "hybrid_local" as VoicePipelineChoice,
                    label: "Local CPU Whisper + PBFDAF AEC (Default)",
                    detail:
                      "PipeWire / cpal + pure-Rust PBFDAF AEC + SpeechBandVAD + whisper.cpp. Private, $0 offline.",
                  },
                  {
                    id: "cloud_live_ws" as VoicePipelineChoice,
                    label: "Cloud Live WebSocket (Gemini Live)",
                    detail:
                      "Gemini Live / OpenAI Realtime bidirectional streaming with VoiceGuard completion gating.",
                  },
                ].map((opt) => {
                  const selected = state.voicePipeline === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => update({ voicePipeline: opt.id })}
                      className={`rounded-xl border p-4 text-left transition space-y-1 ${cardBg}`}
                      style={
                        selected
                          ? {
                              borderColor: "var(--lg-accent)",
                              backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
                            }
                          : undefined
                      }
                    >
                      <div className="text-xs font-semibold">{opt.label}</div>
                      <p className={`text-[11px] leading-snug ${muted}`}>{opt.detail}</p>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-2.5">
              <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
                Default Autonomy &amp; Safety Mode
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {[
                  {
                    id: "hands_free_auto" as OperatingMode,
                    label: "Hands-Free Auto (Recommended)",
                    detail:
                      "Runs normal clicks/typing/scrolling automatically; pops approval only for Delete, Pay, Shell, Credentials.",
                  },
                  {
                    id: "confirm_risky" as OperatingMode,
                    label: "Confirm Risky",
                    detail:
                      "Auto-runs reversible steps; also confirms outbound messages/sends and system settings.",
                  },
                  {
                    id: "assist" as OperatingMode,
                    label: "Guide",
                    detail: "Highlights targets with Liquid Glass spatial ink without sending input.",
                  },
                  {
                    id: "observe" as OperatingMode,
                    label: "Dry-Run",
                    detail: "Evaluates grounding and safety verdicts strictly read-only.",
                  },
                ].map((opt) => {
                  const selected = state.operatingMode === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => update({ operatingMode: opt.id })}
                      className={`rounded-xl border p-3.5 text-left transition space-y-1 ${cardBg}`}
                      style={
                        selected
                          ? {
                              borderColor: "var(--lg-accent)",
                              backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
                            }
                          : undefined
                      }
                    >
                      <div className="text-xs font-semibold">{opt.label}</div>
                      <p className={`text-[11px] leading-snug ${muted}`}>{opt.detail}</p>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        {/* Step 4: Liquid Glass Theme & Dynamic Island Live Preview */}
        {state.currentStep === 3 && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5">
              {LIQUID_GLASS_PRESETS.map((preset) => {
                const selected = previewTheme.preset === preset.preset;
                return (
                  <button
                    key={preset.preset}
                    type="button"
                    onClick={() => applyPreset(preset)}
                    className={`rounded-xl border p-2.5 text-left transition space-y-2 ${cardBg}`}
                    style={
                      selected
                        ? {
                            borderColor: preset.accentHex,
                            boxShadow: `0 0 0 1px ${preset.accentHex}`,
                          }
                        : undefined
                    }
                  >
                    <div className="flex items-center gap-1">
                      <span
                        className="h-3.5 w-3.5 rounded-full ring-1 ring-white/30"
                        style={{ backgroundColor: preset.accentHex }}
                      />
                      <span
                        className="h-3.5 w-3.5 rounded-full ring-1 ring-white/25"
                        style={{ backgroundColor: preset.secondaryHex }}
                      />
                    </div>
                    <div className="text-[11px] font-semibold leading-tight">{preset.label}</div>
                  </button>
                );
              })}
            </div>

            <div className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 ${cardBg}`}>
              <span className="text-xs font-medium">Custom Liquid Accent Color</span>
              <label className="flex items-center gap-2 text-xs">
                <input
                  type="color"
                  value={previewTheme.accentHex}
                  onChange={(e) => applyCustomAccent(e.target.value)}
                  className="h-6 w-8 cursor-pointer rounded bg-transparent"
                />
                <span className="font-mono text-xs">{previewTheme.accentHex}</span>
              </label>
            </div>

            <div className={`rounded-2xl border p-4 space-y-2 ${cardBg}`}>
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-semibold">Live Floating Dynamic Island Preview</span>
                <span className={`font-mono ${muted}`}>
                  {previewTheme.label} · Alt+Space to summon
                </span>
              </div>
              <DynamicIslandWindow
                mode={state.operatingMode}
                onModeChange={(m) => update({ operatingMode: m })}
                voiceListening
                onToggleVoice={() => {}}
                surface="foreground_primary"
                waveformBars={[24, 58, 86, 62, 40, 78, 52, 28]}
                statusText={`Ready · ${state.voicePipeline === "hybrid_local" ? "Local Whisper + AEC" : "Gemini Live WS"}`}
                onEmergencyStop={() => {}}
                liveBroker
                framelessWindow={false}
                isLight={previewTheme.mode === "light"}
              />
            </div>
          </div>
        )}

        {/* Footer Actions */}
        <div className="flex items-center justify-between pt-2 border-t border-current/10">
          <button
            type="button"
            onClick={() => {
              if (state.currentStep > 0) {
                update({ currentStep: state.currentStep - 1 });
              } else {
                handleDismissAndRestore();
              }
            }}
            className="flex items-center gap-1.5 rounded-full border border-current/15 px-4 py-2 text-xs font-medium transition hover:border-[var(--lg-accent)]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            {state.currentStep === 0 ? "Skip for now" : "Back"}
          </button>

          {state.currentStep < STEPS.length - 1 ? (
            <button
              type="button"
              onClick={() => update({ currentStep: state.currentStep + 1 })}
              className="flex items-center gap-1.5 rounded-full px-5 py-2 text-xs font-semibold transition"
              style={{ backgroundColor: "var(--lg-accent)", color: "#090D16" }}
            >
              Continue
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          ) : (
            <button
              type="button"
              onClick={finish}
              className="flex items-center gap-1.5 rounded-full px-5 py-2 text-xs font-semibold transition"
              style={{ backgroundColor: "var(--lg-accent)", color: "#090D16" }}
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              Finish &amp; Launch Studio
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

function FeatureTile({
  title,
  detail,
  cardBg,
  muted,
}: {
  title: string;
  detail: string;
  cardBg: string;
  muted: string;
}) {
  return (
    <div className={`rounded-xl border p-3.5 space-y-1 ${cardBg}`}>
      <div className="flex items-center gap-1.5 text-xs font-semibold">
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--lg-accent-ink)" }} />
        <span>{title}</span>
      </div>
      <p className={`text-[11px] leading-snug ${muted}`}>{detail}</p>
    </div>
  );
}
