import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  FONT_OPTIONS,
  ISLAND_ANCHOR_OPTIONS,
  THEME_PRESETS,
  UI_STYLE_OPTIONS,
  buildThemeCssVars,
  contrastRatio,
  glassParamsFromLevel,
  presetById,
  toWireThemeSpec,
} from "../theme";
import {
  deriveIslandActivityState,
  deriveIslandTalkStatus,
  shouldApplyIslandClickThrough,
  shouldIslandBeRevealed,
  transitionIslandActivity,
} from "../components/DynamicIslandWindow";
import { BrokerClient } from "../lib/brokerClient";
import { toSimpleControlLevel } from "../components/SmallModeView";

describe("Owner-Approved Redesign: Base UI Stack, Themes, Fonts, Styles & Liquid Glass", () => {
  it("uses @base-ui/react exclusively with ZERO @radix-ui packages", () => {
    const pkgPath = path.resolve(__dirname, "../../package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const allDeps = {
      ...(pkg.dependencies ?? {}),
      ...(pkg.devDependencies ?? {}),
    };
    expect(allDeps["@base-ui/react"]).toBeTruthy();
    const radixKeys = Object.keys(allDeps).filter((k) => k.includes("radix"));
    expect(radixKeys).toEqual([]);

    // Confirm offline @fontsource packages are installed
    expect(allDeps["@fontsource/inter"]).toBeTruthy();
    expect(allDeps["@fontsource/plus-jakarta-sans"]).toBeTruthy();
    expect(allDeps["@fontsource/dm-sans"]).toBeTruthy();
    expect(allDeps["@fontsource/space-grotesk"]).toBeTruthy();
    expect(allDeps["@fontsource/jetbrains-mono"]).toBeTruthy();
  });

  it("ships all 8 preloaded Dark & Light themes with WCAG AA ink and broker-safe wire presets", () => {
    expect(THEME_PRESETS.map((p) => p.preset)).toEqual([
      "obsidian_glass",
      "tokyo_night",
      "catppuccin_mocha",
      "catppuccin_latte",
      "nord",
      "rose_pine",
      "gruvbox",
      "pure_light",
    ]);

    const allowedBrokerPresets = new Set([
      "clear_liquid",
      "obsidian_glass",
      "aurora",
      "solar",
      "midnight",
      "custom",
    ]);

    for (const preset of THEME_PRESETS) {
      const wire = toWireThemeSpec(preset);
      expect(allowedBrokerPresets.has(wire.preset)).toBe(true);
      expect(wire.accent_hex).toMatch(/^#[0-9A-F]{6}$/);
      expect(wire.surface_hex).toMatch(/^#[0-9A-F]{6}$/);
      expect(wire.text_hex).toMatch(/^#[0-9A-F]{6}$/);

      const css = buildThemeCssVars(preset) as Record<string, string>;
      expect(contrastRatio(css["--lg-accent-ink"], preset.surfaceHex)).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("supports all 6 offline fonts, Vega/Maia/Nova styles, and 0..100% Liquid Glass slider", () => {
    expect(FONT_OPTIONS.map((f) => f.id)).toEqual([
      "inter",
      "plus_jakarta_sans",
      "dm_sans",
      "space_grotesk",
      "system_sans",
      "jetbrains_mono",
    ]);
    expect(UI_STYLE_OPTIONS.map((s) => s.id)).toEqual(["vega", "maia", "nova"]);
    expect(ISLAND_ANCHOR_OPTIONS.map((a) => a.id)).toEqual([
      "top-center",
      "top-left",
      "top-right",
      "bottom-center",
    ]);

    const solid = glassParamsFromLevel(0, false);
    expect(solid.surfaceOpacity).toBe(1);
    expect(solid.blurRadiusPx).toBe(0);
    expect(solid.glowIntensity).toBe(0);

    const crystal = glassParamsFromLevel(100, false);
    expect(crystal.surfaceOpacity).toBeLessThan(0.5);
    expect(crystal.blurRadiusPx).toBe(34);
    expect(crystal.glowIntensity).toBeGreaterThan(0.45);

    const maiaJetbrains = buildThemeCssVars({
      ...presetById("tokyo_night"),
      fontFamily: "jetbrains_mono",
      uiStyle: "maia",
      glassLevel: 0,
      glass: solid,
    }) as Record<string, string>;
    expect(maiaJetbrains["--font-sans"]).toContain("JetBrains Mono");
    expect(maiaJetbrains["--radius"]).toBe("1rem");
  });

  it("handles Liquid-Drop Dynamic Island auto-hide, edge-hover reveal, and speaking state", () => {
    expect(
      shouldIslandBeRevealed({
        activity: "idle",
        autoHide: true,
        pointerInside: false,
        edgeHovered: false,
        recentActivityActive: false,
      })
    ).toBe(false);

    expect(
      shouldIslandBeRevealed({
        activity: "idle",
        autoHide: true,
        pointerInside: false,
        edgeHovered: true,
        recentActivityActive: false,
      })
    ).toBe(true);

    expect(
      shouldIslandBeRevealed({
        activity: "speaking",
        autoHide: true,
        pointerInside: false,
        edgeHovered: false,
        recentActivityActive: false,
      })
    ).toBe(true);

    expect(
      deriveIslandActivityState({
        mode: "hands_free_auto",
        voiceListening: false,
        isThinking: false,
        isActing: false,
        isSpeaking: true,
        pendingApprovalCount: 0,
      })
    ).toBe("speaking");

    expect(transitionIslandActivity("idle", { type: "speaking_started" })).toBe("speaking");
    expect(transitionIslandActivity("speaking", { type: "speaking_finished" })).toBe("idle");

    // PR #20 voice_state lifecycle pulls out Dynamic Island automatically for active/error states
    for (const activeState of ["listening", "hearing", "acting", "speaking", "error"] as const) {
      expect(
        shouldIslandBeRevealed({
          activity: "idle",
          voicePipelineState: activeState,
          autoHide: true,
          pointerInside: false,
          edgeHovered: false,
          recentActivityActive: false,
        })
      ).toBe(true);
    }

    expect(
      deriveIslandActivityState({
        mode: "hands_free_auto",
        voiceListening: true,
        voicePipelineState: "hearing",
        isThinking: false,
        isActing: false,
        pendingApprovalCount: 0,
      })
    ).toBe("hearing");

    expect(
      deriveIslandActivityState({
        mode: "hands_free_auto",
        voiceListening: false,
        voicePipelineState: "error",
        isThinking: false,
        isActing: false,
        pendingApprovalCount: 0,
      })
    ).toBe("error");

    expect(
      deriveIslandTalkStatus({
        activity: "error",
        voiceError: "Gemini Live socket closed",
      })
    ).toContain("Gemini Live socket closed");

    expect(
      deriveIslandTalkStatus({
        activity: "speaking",
        assistantReply: "Opening Thunderbird now.",
      })
    ).toBe("Speaking: Opening Thunderbird now.");
  });

  it("defaults voice mode to hands_free_vad and wires talkback_enabled cleanly", async () => {
    const client = new BrokerClient();
    const initial = await client.getVoiceStatus();
    expect(initial.trigger_mode).toBe("hands_free_vad");
    expect(initial.talkback_enabled).toBe(true);

    const muted = await client.setVoiceMode("gemini_live", "hands_free_vad", false);
    expect(muted.talkback_enabled).toBe(false);

    const unmuted = await client.setVoiceMode("gemini_live", "hands_free_vad", true);
    expect(unmuted.talkback_enabled).toBe(true);
  });

  it("maps operating modes to the simple 3-state Control Level cleanly", () => {
    expect(toSimpleControlLevel("hands_free_auto")).toBe("hands_free_auto");
    expect(toSimpleControlLevel("confirm_risky")).toBe("confirm_risky");
    expect(toSimpleControlLevel("assist")).toBe("assist");
    expect(toSimpleControlLevel("observe")).toBe("assist");
  });

  it("never applies native island click-through while hidden or non-frameless", () => {
    expect(
      shouldApplyIslandClickThrough({
        framelessWindow: true,
        windowVisible: false,
        documentHidden: false,
      })
    ).toBe(false);
    expect(
      shouldApplyIslandClickThrough({
        framelessWindow: true,
        windowVisible: true,
        documentHidden: true,
      })
    ).toBe(false);
    expect(
      shouldApplyIslandClickThrough({
        framelessWindow: false,
        windowVisible: true,
        documentHidden: false,
      })
    ).toBe(false);
    expect(
      shouldApplyIslandClickThrough({
        framelessWindow: true,
        windowVisible: true,
        documentHidden: false,
      })
    ).toBe(true);
  });

  it("exposes Gemini Live (Fastest — Live Screen + Voice) brain and renders live multi-step progress", async () => {
    const client = new BrokerClient();
    const accounts = await client.listProviderAccounts();
    const geminiLive = accounts.accounts.find((a) => a.id === "gemini_live");
    expect(geminiLive).toBeTruthy();
    expect(geminiLive?.name).toContain("Gemini Live");

    const switched = await client.selectProviderAccount("gemini_live");
    expect(switched.active_account_id).toBe("gemini_live");
    expect(switched.accounts.find((a) => a.id === "gemini_live")?.active).toBe(true);

    expect(
      deriveIslandTalkStatus({
        activity: "acting",
        statusText: "Step 2: Opening new tab…",
      })
    ).toBe("Step 2: Opening new tab…");
  });
});
