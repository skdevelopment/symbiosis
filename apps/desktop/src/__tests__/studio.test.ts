import { describe, expect, it } from "vitest";
import {
  LIQUID_GLASS_PRESETS,
  buildThemeCssVars,
  contrastRatio,
  exportThemeJson,
  fromWireThemeSpec,
  importThemeJson,
  presetById,
  toWireThemeSpec,
} from "../theme";
import { buildLatencyStages, totalLatency } from "../components/ReplayPanel";
import {
  activityPresentation,
  deriveIslandActivityState,
  transitionIslandActivity,
} from "../components/DynamicIslandWindow";
import {
  DEFAULT_ONBOARDING_STATE,
  ONBOARDING_STORAGE_KEY,
  loadOnboardingState,
  resetOnboardingState,
  saveOnboardingState,
} from "../components/OnboardingWizard";
import { buildMcpClientSnippets } from "../components/DiagnosticsPanel";
import { BrokerClient } from "../lib/brokerClient";
import type { ReplayStep } from "../types";

function createMemoryStorage(): Pick<Storage, "getItem" | "setItem" | "removeItem"> {
  const map = new Map<string, string>();
  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => {
      map.set(key, value);
    },
    removeItem: (key: string) => {
      map.delete(key);
    },
  };
}

describe("Liquid Glass Theme Engine & JSON Import/Export", () => {
  it("exports and re-imports all eight preloaded presets losslessly", () => {
    expect(LIQUID_GLASS_PRESETS).toHaveLength(8);
    for (const preset of LIQUID_GLASS_PRESETS) {
      const json = exportThemeJson(preset);
      const parsed = importThemeJson(json);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(parsed.theme.accentHex).toBe(preset.accentHex);
        expect(parsed.theme.secondaryHex).toBe(preset.secondaryHex);
        expect(parsed.theme.surfaceHex).toBe(preset.surfaceHex);
        expect(parsed.theme.mode).toBe(preset.mode);
        expect(parsed.theme.glass.blurRadiusPx).toBe(preset.glass.blurRadiusPx);
      }
    }
  });

  it("imports broker wire snake_case ThemeSpec, clamps optical params, and rejects malformed colors", () => {
    const aurora = presetById("aurora");
    const wire = toWireThemeSpec(aurora);
    const parsed = importThemeJson(JSON.stringify(wire));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.theme.accentHex).toBe(aurora.accentHex);
      expect(parsed.theme.preset).toBe("aurora");
    }

    const clamped = importThemeJson(
      JSON.stringify({
        mode: "dark",
        accentHex: "#34d399",
        surfaceHex: "#0b0f17",
        glass: {
          surfaceOpacity: 5.0,
          blurRadiusPx: 999,
          borderOpacity: -1,
          glowIntensity: 2.5,
        },
      })
    );
    expect(clamped.ok).toBe(true);
    if (clamped.ok) {
      expect(clamped.theme.glass.surfaceOpacity).toBe(1);
      expect(clamped.theme.glass.blurRadiusPx).toBe(64);
      expect(clamped.theme.glass.borderOpacity).toBe(0.05);
      expect(clamped.theme.glass.glowIntensity).toBe(1);
    }

    const roundTrip = fromWireThemeSpec(wire, "#EC4899");
    expect(roundTrip.secondaryHex).toBe("#EC4899");
    const vars = buildThemeCssVars(roundTrip) as Record<string, string>;
    expect(vars["--lg-accent"]).toBe(aurora.accentHex);
    expect(vars["--lg-secondary"]).toBe("#EC4899");
    expect(vars["--lg-text"]).toBe(aurora.textHex);
    expect(vars["--lg-accent-ink"]).toBeTruthy();

    // Verify WCAG AA (>= 4.5:1) contrast for --lg-accent-ink on ALL presets including Solar & Clear Liquid.
    for (const preset of LIQUID_GLASS_PRESETS) {
      const css = buildThemeCssVars(preset) as Record<string, string>;
      expect(css["--lg-text"]).toBe(preset.textHex.toUpperCase());
      const ratio = contrastRatio(css["--lg-accent-ink"], preset.surfaceHex);
      expect(ratio).toBeGreaterThanOrEqual(4.5);
    }

    const invalid = importThemeJson(JSON.stringify({ accentHex: "not-hex", surfaceHex: "#000000" }));
    expect(invalid.ok).toBe(false);
    const badMode = importThemeJson(
      JSON.stringify({ mode: "neon", accentHex: "#112233", surfaceHex: "#000000" })
    );
    expect(badMode.ok).toBe(false);
    expect(importThemeJson("{invalid").ok).toBe(false);
  });
});

describe("Onboarding Wizard State Persistence", () => {
  it("loads defaults when empty, persists across reloads, and resets cleanly", () => {
    const storage = createMemoryStorage();
    const initial = loadOnboardingState(storage);
    expect(initial).toEqual(DEFAULT_ONBOARDING_STATE);
    expect(initial.completed).toBe(false);

    const updated = {
      ...initial,
      completed: true,
      currentStep: 3,
      plannerKind: "ollama" as const,
      deciderTier: "ollama_logprobs" as const,
      voicePipeline: "hybrid_local" as const,
      operatingMode: "assist" as const,
      themePreset: "aurora" as const,
      customAccentHex: "#2DD4BF",
    };
    saveOnboardingState(updated, storage);
    expect(storage.getItem(ONBOARDING_STORAGE_KEY)).toBeTruthy();

    const reloaded = loadOnboardingState(storage);
    expect(reloaded).toEqual(updated);

    const reset = resetOnboardingState(storage);
    expect(reset).toEqual(DEFAULT_ONBOARDING_STATE);
    expect(loadOnboardingState(storage)).toEqual(DEFAULT_ONBOARDING_STATE);
  });

  it("recovers safely from corrupted storage payloads and invalid field values", () => {
    const storage = createMemoryStorage();
    storage.setItem(ONBOARDING_STORAGE_KEY, "{not-valid-json");
    expect(loadOnboardingState(storage)).toEqual(DEFAULT_ONBOARDING_STATE);

    storage.setItem(
      ONBOARDING_STORAGE_KEY,
      JSON.stringify({
        completed: true,
        currentStep: 99,
        plannerKind: "unknown_provider",
        deciderTier: "bad_tier",
        operatingMode: "yolo",
        customAccentHex: "invalid",
      })
    );
    const sanitized = loadOnboardingState(storage);
    expect(sanitized.completed).toBe(true);
    expect(sanitized.currentStep).toBe(3);
    expect(sanitized.plannerKind).toBe(DEFAULT_ONBOARDING_STATE.plannerKind);
    expect(sanitized.deciderTier).toBe(DEFAULT_ONBOARDING_STATE.deciderTier);
    expect(sanitized.operatingMode).toBe(DEFAULT_ONBOARDING_STATE.operatingMode);
    expect(sanitized.customAccentHex).toBe(DEFAULT_ONBOARDING_STATE.customAccentHex);
  });
});

describe("Dynamic Island State Transitions & Presentation", () => {
  it("transitions through Idle, Listening, Thinking, Acting, Confirm, and Preempted cleanly", () => {
    let state = transitionIslandActivity("idle", { type: "summon" });
    expect(state).toBe("listening");

    state = transitionIslandActivity(state, { type: "command_submitted" });
    expect(state).toBe("thinking");

    state = transitionIslandActivity(state, {
      type: "command_result",
      requiresApproval: false,
      executed: true,
    });
    expect(state).toBe("acting");

    state = transitionIslandActivity(state, { type: "action_settled" });
    expect(state).toBe("listening");

    state = transitionIslandActivity(state, { type: "command_submitted" });
    state = transitionIslandActivity(state, {
      type: "command_result",
      requiresApproval: true,
      executed: false,
    });
    expect(state).toBe("confirm");

    state = transitionIslandActivity(state, { type: "emergency_stop" });
    expect(state).toBe("preempted");
    expect(transitionIslandActivity(state, { type: "toggle_voice", listening: true })).toBe(
      "preempted"
    );

    state = transitionIslandActivity(state, { type: "resume" });
    expect(state).toBe("idle");
  });

  it("derives visual priority order accurately (Preempted > Confirm > Thinking > Acting > Listening > Idle)", () => {
    expect(
      deriveIslandActivityState({
        mode: "preempted",
        voiceListening: true,
        isThinking: true,
        isActing: true,
        pendingApprovalCount: 2,
      })
    ).toBe("preempted");

    expect(
      deriveIslandActivityState({
        mode: "confirm_risky",
        voiceListening: true,
        isThinking: true,
        isActing: false,
        pendingApprovalCount: 1,
      })
    ).toBe("confirm");

    expect(
      deriveIslandActivityState({
        mode: "confirm_risky",
        voiceListening: false,
        isThinking: false,
        isActing: false,
        pendingApprovalCount: 0,
      })
    ).toBe("idle");

    expect(activityPresentation("confirm").label).toBe("Confirm");
    expect(activityPresentation("listening").pulse).toBe(true);
    expect(activityPresentation("idle").pulse).toBe(false);
  });
});

describe("Diagnostics & MCP Quick-Connect Snippets", () => {
  it("provides 1-click copyable snippets for Claude Code, Codex, Cursor, OpenCode, and Antigravity", () => {
    const snippets = buildMcpClientSnippets();
    expect(snippets.map((s) => s.id)).toEqual([
      "claude_code",
      "codex",
      "cursor",
      "opencode",
      "antigravity",
    ]);
    for (const s of snippets) {
      expect(s.snippet.trim().length).toBeGreaterThan(10);
      expect(s.snippet).toContain("symbiosis");
      expect(s.snippet).toContain("mcp");
    }
  });
});

describe("Replay & Latency Breakdown", () => {
  it("breaks down all 6 pipeline stages accurately", () => {
    const step: ReplayStep = {
      epoch: 10,
      action_id: "act-10",
      timestamp_ms: 1700000000000,
      app: "Mail",
      surface: "foreground_primary",
      action_summary: "Click Send",
      grounding_tier: "Tier 2 System-1 Choice",
      risk_tier: "consequential",
      safety_verdict: "Pending Approval Pill",
      masked_password_boxes: 0,
      status: "Pending Approval Pill",
      latency: {
        capture_ms: 1.5,
        vad_stt_ms: 14.0,
        decider_ms: 32.5,
        grounding_ms: 2.0,
        planner_ms: 8.0,
        safety_gate_ms: 0.5,
        execution_ms: 1.5,
      },
    };
    const stages = buildLatencyStages(step.latency);
    expect(stages.map((s) => s.id)).toEqual([
      "capture",
      "vad_stt",
      "decider",
      "planner",
      "safety_gate",
      "input",
    ]);
    expect(totalLatency(step)).toBeCloseTo(60.0, 5);
  });
});

describe("BrokerClient Standalone Fallback, Safety & Diagnostics", () => {
  it("falls back cleanly to standalone preview when no Tauri runtime or live broker is reachable", async () => {
    const client = new BrokerClient();
    const snapshot = await client.connect();
    expect(snapshot.live).toBe(false);
    expect(snapshot.connection).toBeNull();
    expect(client.isLive()).toBe(false);

    const bridgeStatus = await client.getBridgeStatus();
    expect(bridgeStatus.connected).toBe(false);
    expect(bridgeStatus.mode).toBe("standalone_preview");

    const diag = await client.getDoctorDiagnostics();
    expect(diag.broker_connected).toBe(false);
    expect(diag.host.approval_capture_exclusion).toBe(false);
    expect(diag.hotkeys.summon_shortcut).toBe("Alt+Space");

    // Non-Tauri IPC helpers return clean null/false fallbacks without throwing.
    expect(await client.toggleNativeIsland()).toBeNull();
    expect(await client.positionIslandTopCenter()).toBe(false);
    expect(await client.setIslandClickThrough(true)).toBeNull();
  });

  it("classifies standard, consequential, and L0 hard-forbidden commands and triggers stop", async () => {
    const client = new BrokerClient();

    const std = await client.submitCommand("Focus docs search box", "Firefox");
    expect(std.risk_tier).toBe("standard");
    expect(std.allowed).toBe(true);
    expect(std.executed).toBe(true);

    const risky = await client.submitCommand("Pay $450 invoice in Bank", "Bank");
    expect(risky.risk_tier).toBe("consequential");
    expect(risky.requires_human_approval).toBe(true);
    expect(risky.executed).toBe(false);

    const blocked = await client.submitCommand("Run rm -rf /tmp/secret", "Terminal");
    expect(blocked.risk_tier).toBe("hard_forbidden");
    expect(blocked.allowed).toBe(false);
    expect(blocked.executed).toBe(false);

    const stop = await client.emergencyStop();
    expect(stop.stopped).toBe(true);
    expect(stop.mode).toBe("preempted");
    expect(stop.latency_us).toBeLessThan(5000);
  });
});
