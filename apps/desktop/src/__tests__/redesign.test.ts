import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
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
import { BrokerClient, createDefaultGrounderStatus } from "../lib/brokerClient";
import { SmallModeView, toSimpleControlLevel } from "../components/SmallModeView";
import {
  GROUNDER_BACKEND_OPTIONS,
  SettingsAccountsTab,
} from "../components/SettingsAccountsTab";
import { SettingsAdvancedTab } from "../components/SettingsAdvancedTab";
import { mergeRuntimeModeWithSafety } from "../App";
import { TooltipProvider } from "@/components/ui/tooltip";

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

    // CRITICAL REGRESSION: SSE `connected` / `island_updated` / `mode_changed` carry broker
    // runtime_mode `"assist"` for `hands_free_auto` — merging MUST preserve `"hands_free_auto"`!
    expect(mergeRuntimeModeWithSafety("assist", "hands_free_auto")).toBe("hands_free_auto");
    expect(mergeRuntimeModeWithSafety("confirm_risky", "confirm_risky")).toBe("confirm_risky");
    expect(mergeRuntimeModeWithSafety("observe", "assist")).toBe("assist");
    expect(mergeRuntimeModeWithSafety("preempted", "hands_free_auto")).toBe("preempted");
  });

  it("highlights ONLY the active Control Level button with Base UI pressed attrs and updates /v1/safety", async () => {
    const renderControlHtml = (mode: "hands_free_auto" | "confirm_risky" | "assist" | "observe") =>
      renderToStaticMarkup(
        React.createElement(
          TooltipProvider,
          null,
          React.createElement(SmallModeView, {
            mode,
            onModeChange: vi.fn(),
            voiceListening: false,
            isSpeaking: false,
            speakReplies: true,
            onSpeakRepliesChange: vi.fn(),
            onToggleVoice: vi.fn(),
            onEmergencyStop: vi.fn(),
            waveformBars: [4, 4, 4, 4],
            conversation: [],
            onSubmitCommand: async () => undefined,
            pendingApprovalCount: 0,
            onOpenPendingApproval: vi.fn(),
            nativeIslandVisible: false,
            onToggleIsland: vi.fn(),
            onExpandLargeMode: vi.fn(),
            onOpenSettings: vi.fn(),
            activeAccountLabel: "Gemini Live",
            micLabel: "Default Mic",
            liveBroker: true,
          })
        )
      );

    const extractButtonTag = (html: string, label: string) => {
      const re = new RegExp(`<button[^>]*>${label}</button>`);
      const match = html.match(re);
      expect(match, `expected button '${label}' in rendered SmallModeView`).toBeTruthy();
      return match![0];
    };

    // 1. hands_free_auto -> ONLY Auto has aria-pressed="true" + data-pressed + high-contrast primary classes
    const autoHtml = renderControlHtml("hands_free_auto");
    const autoBtn = extractButtonTag(autoHtml, "Auto");
    const askBtn1 = extractButtonTag(autoHtml, "Ask First");
    const watchBtn1 = extractButtonTag(autoHtml, "Watch Only");
    expect(autoBtn).toContain('aria-pressed="true"');
    expect(autoBtn).toContain("data-pressed");
    expect(autoBtn).toContain("data-[pressed]:bg-primary");
    expect(autoBtn).toContain("data-[pressed]:text-primary-foreground");
    expect(askBtn1).toContain('aria-pressed="false"');
    expect(watchBtn1).toContain('aria-pressed="false"');

    // 2. confirm_risky -> ONLY Ask First is pressed
    const askHtml = renderControlHtml("confirm_risky");
    expect(extractButtonTag(askHtml, "Auto")).toContain('aria-pressed="false"');
    expect(extractButtonTag(askHtml, "Ask First")).toContain('aria-pressed="true"');
    expect(extractButtonTag(askHtml, "Watch Only")).toContain('aria-pressed="false"');

    // 3. assist / observe (guide / dry_run) -> ONLY Watch Only is pressed
    for (const roMode of ["assist", "observe"] as const) {
      const watchHtml = renderControlHtml(roMode);
      expect(extractButtonTag(watchHtml, "Auto")).toContain('aria-pressed="false"');
      expect(extractButtonTag(watchHtml, "Ask First")).toContain('aria-pressed="false"');
      expect(extractButtonTag(watchHtml, "Watch Only")).toContain('aria-pressed="true"');
    }

    // 4. Clicking each of the 3 levels sends the exact expected mode to PUT /v1/safety
    const sentModes: string[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      const body = init?.body ? JSON.parse(String(init.body)) as { mode: string } : { mode: "hands_free_auto" };
      sentModes.push(body.mode);
      return new Response(
        JSON.stringify({
          safety: {
            mode: body.mode,
            confirm_send: false,
            confirm_new_recipient: true,
            confirm_system_settings: false,
          },
          runtime_mode: body.mode === "hands_free_auto" ? "assist" : body.mode === "confirm_risky" ? "confirm_risky" : "observe",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }) as typeof fetch;

    try {
      const client = new BrokerClient();
      (client as unknown as { connection: { port: number; token: string } }).connection = {
        port: 47777,
        token: "test-token",
      };
      const r1 = await client.updateSafetySettings({ mode: "confirm_risky" });
      expect(r1.mode).toBe("confirm_risky");
      const r2 = await client.updateSafetySettings({ mode: "assist" });
      expect(r2.mode).toBe("assist");
      const r3 = await client.updateSafetySettings({ mode: "hands_free_auto" });
      expect(r3.mode).toBe("hands_free_auto");
      expect(sentModes).toEqual(["confirm_risky", "guide", "hands_free_auto"]);
    } finally {
      globalThis.fetch = origFetch;
    }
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

  it("renders Click Precision (GUI Grounder) selector, local GPU setup command, and updates via BrokerClient", async () => {
    expect(GROUNDER_BACKEND_OPTIONS.map((o) => o.id)).toEqual([
      "auto",
      "local_llama",
      "gemini_computer_use",
      "openai_computer_use",
      "claude_computer_use",
      "openrouter_gui",
    ]);

    const client = new BrokerClient();
    const initial = await client.getGrounderStatus();
    expect(initial.config.backend).toBe("auto");
    expect(initial.local_health.setup_command).toContain("llama-server");

    const updated = await client.updateGrounderConfig({
      backend: "local_llama",
      local_url: "http://127.0.0.1:8090",
      timeout_ms: 2000,
    });
    expect(updated.config.backend).toBe("local_llama");
    expect(updated.config.timeout_ms).toBe(2000);

    const testRes = await client.testGrounder("Symbiosis agent in Orca left sidebar");
    expect(testRes.ok).toBe(true);
    expect(testRes.x).toBeGreaterThan(0);

    const accounts = await client.listProviderAccounts();
    const providers = await client.fetchProviders();
    const accountsHtml = renderToStaticMarkup(
      React.createElement(SettingsAccountsTab, {
        accounts,
        providers,
        savedSecrets: {},
        grounder: {
          ...createDefaultGrounderStatus(),
          gemini_ready: true,
          status_badge: "Gemini Ready",
          resolved_backend: "gemini_computer_use",
        },
        onSelectAccount: async () => undefined,
        onRefreshAccounts: async () => undefined,
        onSaveSecret: async () => ({
          saved: true,
          provider: "gemini",
          masked: "••••1234",
          storage: "os_keychain",
        }),
        onSelectLocalModel: async () => undefined,
        onUpdateGrounder: async () => undefined,
        onTestGrounder: async () => testRes,
        onRefreshGrounder: async () => undefined,
      })
    );
    expect(accountsHtml).toContain("Click Precision (GUI Grounder)");
    expect(accountsHtml).toContain("Auto (Best Available)");
    expect(accountsHtml).toContain("Local GPU (Dexter-1 / Holo-3.1)");
    expect(accountsHtml).toContain("Gemini Cloud");
    expect(accountsHtml).toContain("OpenRouter (Holo / UI-TARS / GroundNext)");
    expect(accountsHtml).toContain("Gemini Ready");
    expect(accountsHtml).toContain("Test Grounder");
    expect(accountsHtml).toContain("llama-server -hf SteelmanLabs/Dexter-1-0.8B-GGUF --port 8090 -ngl 99");
    expect(accountsHtml).toContain("Anthropic (Claude)");

    const advancedHtml = renderToStaticMarkup(
      React.createElement(SettingsAdvancedTab, {
        providers,
        grounder: createDefaultGrounderStatus(),
        onSaveProviders: async () => undefined,
        onUpdateGrounder: async () => undefined,
        recentEvents: [],
      })
    );
    expect(advancedHtml).toContain("GUI Grounder Endpoints");
    expect(advancedHtml).toContain("UI-TARS 1.5 7B");
    expect(advancedHtml).toContain("Holo 3.1 9B");
    expect(advancedHtml).toContain("Refine Labeled Clicks");
  });
});
