import { describe, expect, it } from "vitest";
import { routeBrokerSessionEvent } from "../App";
import {
  APPROVAL_MIN_DWELL_MS,
  canUnlockApproval,
  computeArmingState,
  evaluateApprovalKeyDown,
} from "../components/ApprovalPopupWindow";
import {
  deriveIslandTalkStatus,
  isInteractiveOrTypingTarget,
} from "../components/DynamicIslandWindow";
import {
  canActivateAccount,
  formatSavedSecretBadge,
  formatSecretStorageNotice,
} from "../components/ProvidersPanel";
import {
  LOCKED_SAFETY_CATEGORIES,
  SAFETY_MODES,
  applySafetyModeSelection,
} from "../components/SafetyApprovalsPanel";
import {
  VOICE_ENGINE_OPTIONS,
  VOICE_TRIGGER_OPTIONS,
  formatMicTestSummary,
  resolveVoiceEngineOption,
} from "../components/VoicePanel";
import { BrokerClient, parseSseBuffer } from "../lib/brokerClient";
import { normalizeWaveform16 } from "../lib/useMicAnalyser";
import type { DetectedProviderAccount } from "../types";

describe("ApprovalPopupWindow Security State Machine (350ms Dwell, Scroll, F8, Enter/Space Block)", () => {
  it("locks Allow Once during the first 350ms and unlocks once armed and scrolled", () => {
    expect(APPROVAL_MIN_DWELL_MS).toBe(350);

    const atStart = computeArmingState(10_000, 10_000);
    expect(atStart.isArmed).toBe(false);
    expect(atStart.remainingMs).toBe(350);
    expect(atStart.progressPct).toBe(0);

    const mid = computeArmingState(10_000, 10_175);
    expect(mid.isArmed).toBe(false);
    expect(mid.remainingMs).toBe(175);
    expect(mid.progressPct).toBe(50);

    const armed = computeArmingState(10_000, 10_350);
    expect(armed.isArmed).toBe(true);
    expect(armed.remainingMs).toBe(0);
    expect(armed.progressPct).toBe(100);

    // Blocked while arming
    expect(
      canUnlockApproval({
        isArmed: false,
        requiresScroll: false,
        scrolledToEnd: true,
        expired: false,
      })
    ).toBe(false);

    // Blocked while overflowing payload is unscrolled
    expect(
      canUnlockApproval({
        isArmed: true,
        requiresScroll: true,
        scrolledToEnd: false,
        expired: false,
      })
    ).toBe(false);

    // Blocked once expired (timeouts always deny)
    expect(
      canUnlockApproval({
        isArmed: true,
        requiresScroll: false,
        scrolledToEnd: true,
        expired: true,
      })
    ).toBe(false);

    // Blocked when TOCTOU is stale (screen changed)
    expect(
      canUnlockApproval({
        isArmed: true,
        requiresScroll: false,
        scrolledToEnd: true,
        expired: false,
        toctouFresh: false,
      })
    ).toBe(false);

    // Unlocked once armed, scrolled, TOCTOU-fresh, and unexpired
    expect(
      canUnlockApproval({
        isArmed: true,
        requiresScroll: true,
        scrolledToEnd: true,
        expired: false,
        toctouFresh: true,
      })
    ).toBe(true);
  });

  it("explicitly blocks Enter and Space, denies immediately on Escape, and approves on armed F8", () => {
    for (const blockedKey of ["Enter", " ", "Spacebar"]) {
      const outcome = evaluateApprovalKeyDown({
        key: blockedKey,
        isArmed: true,
        requiresScroll: false,
        scrolledToEnd: true,
        expired: false,
      });
      expect(outcome.action).toBe("blocked_enter_space");
    }

    // Escape denies immediately even before 350ms arming or scrolling
    expect(
      evaluateApprovalKeyDown({
        key: "Escape",
        isArmed: false,
        requiresScroll: true,
        scrolledToEnd: false,
        expired: false,
      })
    ).toEqual({ action: "deny" });

    // F8 blocked before arming
    expect(
      evaluateApprovalKeyDown({
        key: "F8",
        isArmed: false,
        requiresScroll: false,
        scrolledToEnd: true,
        expired: false,
      }).action
    ).toBe("blocked_arming");

    // F8 blocked before scrolling overflowing payload
    expect(
      evaluateApprovalKeyDown({
        key: "F8",
        isArmed: true,
        requiresScroll: true,
        scrolledToEnd: false,
        expired: false,
      }).action
    ).toBe("blocked_scroll");

    // F8 blocked when TOCTOU is stale
    expect(
      evaluateApprovalKeyDown({
        key: "F8",
        isArmed: true,
        requiresScroll: false,
        scrolledToEnd: true,
        expired: false,
        toctouFresh: false,
      }).action
    ).toBe("blocked_toctou");

    // F8 confirms once armed, TOCTOU-fresh, and scrolled
    expect(
      evaluateApprovalKeyDown({
        key: "F8",
        isArmed: true,
        requiresScroll: true,
        scrolledToEnd: true,
        expired: false,
        toctouFresh: true,
      })
    ).toEqual({ action: "approve_f8" });
  });

  it("enforces 350ms dwell and supports Allow Once, F8, and Deny via BrokerClient", async () => {
    const client = new BrokerClient();
    const testChallenge = await client.triggerTestApproval("PAY");
    expect(testChallenge.category).toBe("PAY");
    expect(testChallenge.is_test).toBe(true);

    // Sub-350ms approval rejected
    await expect(
      client.resolveApprovalPhysical(testChallenge.challenge_id, true, 120, false, true)
    ).rejects.toThrow(/arming dwell not yet met/);

    // Armed F8 approval succeeds
    const approved = await client.resolveApprovalPhysical(
      testChallenge.challenge_id,
      true,
      410,
      true,
      true
    );
    expect(approved.approved).toBe(true);
    expect(approved.via_f8).toBe(true);
    expect(approved.dwell_ms).toBe(410);
    expect("signature_hex" in approved).toBe(false);

    // Broker-backed challenges fail closed inside apps/desktop (never forged)
    const brokerChallenge = await client.openApprovalPopup({
      category: "PAY",
      target_app: "Bank",
      summary: "Wire $500",
      broker_backed: true,
      is_test: false,
      require_f8_2fa: true,
    });
    await expect(
      client.resolveApprovalPhysical(brokerChallenge.challenge_id, true, 500, true, true)
    ).rejects.toThrow(/symbiosis-approval/i);

    // Deny succeeds immediately before 350ms
    const deleteChallenge = await client.triggerTestApproval("DELETE");
    const denied = await client.resolveApprovalPhysical(
      deleteChallenge.challenge_id,
      false,
      45,
      false,
      false
    );
    expect(denied.approved).toBe(false);
    expect(denied.timed_out).toBe(false);
  });
});

describe("SafetyApprovalsPanel Hands-Free Auto Mode & Locked Invariants", () => {
  it("exposes all four interactive modes and locks Delete, Pay, Shell, and Credentials", async () => {
    expect(SAFETY_MODES.map((m) => m.id)).toEqual([
      "hands_free_auto",
      "confirm_risky",
      "assist",
      "observe",
    ]);
    expect(LOCKED_SAFETY_CATEGORIES.map((c) => c.id)).toEqual([
      "delete",
      "pay",
      "shell",
      "credentials",
    ]);

    const client = new BrokerClient();
    const initial = await client.getSafetySettings();
    expect(initial.mode).toBe("hands_free_auto");
    expect(initial.locked_protections).toEqual({
      delete: true,
      pay: true,
      shell: true,
      credentials: true,
    });

    const switched = applySafetyModeSelection(initial, "confirm_risky");
    expect(switched.mode).toBe("confirm_risky");
    expect(switched.locked_protections).toEqual({
      delete: true,
      pay: true,
      shell: true,
      credentials: true,
    });

    const updated = await client.updateSafetySettings({
      mode: "hands_free_auto",
      confirm_outbound_messages: true,
      confirm_new_recipients: false,
      confirm_system_settings: true,
    });
    expect(updated.mode).toBe("hands_free_auto");
    expect(updated.confirm_outbound_messages).toBe(true);
    expect(updated.confirm_new_recipients).toBe(false);
    expect(updated.confirm_system_settings).toBe(true);
    expect(updated.locked_protections.delete).toBe(true);
    expect(updated.locked_protections.pay).toBe(true);
    expect(updated.locked_protections.shell).toBe(true);
    expect(updated.locked_protections.credentials).toBe(true);
  });
});

describe("ProvidersPanel Existing Accounts & Masked OS Keychain Secrets", () => {
  it("activates detected provider accounts in 1 click and enforces explicit ToS opt-in for Claude", async () => {
    const client = new BrokerClient();
    const initial = await client.listProviderAccounts();
    expect(initial.accounts.map((a) => a.id)).toEqual([
      "gemini_live",
      "antigravity",
      "codex",
      "acp",
      "claude",
    ]);

    const codexActivated = await client.selectProviderAccount("codex");
    expect(codexActivated.active_account_id).toBe("codex");
    expect(codexActivated.accounts.find((a) => a.id === "codex")?.active).toBe(true);

    const claudeAccount = initial.accounts.find(
      (a) => a.id === "claude"
    ) as DetectedProviderAccount;
    // Uninstalled accounts MUST remain disabled even if ToS is checked.
    expect(claudeAccount.detected).toBe(false);
    expect(canActivateAccount(claudeAccount, false)).toBe(false);
    expect(canActivateAccount(claudeAccount, true)).toBe(false);
    expect(canActivateAccount({ ...claudeAccount, detected: true }, false)).toBe(false);
    expect(canActivateAccount({ ...claudeAccount, detected: true }, true)).toBe(true);

    // Uninstalled account rejected by BrokerClient too
    await expect(client.selectProviderAccount("claude", true)).rejects.toThrow(/not installed/i);

    // Local model routing updates active planner cleanly
    const localRes = await client.selectLocalModel("ollama", "http://127.0.0.1:11434/v1", "qwen3:8b");
    expect(localRes.providers.active_planner).toBe("ollama");
  });

  it("saves BYOK API keys returning masked preview and honest storage tier warnings", async () => {
    const client = new BrokerClient();
    const rawSecret = "AIzaSy-Example-VerySecretKey-9482";
    const saved = await client.saveProviderSecret("gemini", rawSecret);

    expect(saved.saved).toBe(true);
    expect(saved.provider).toBe("gemini");
    expect(saved.masked).toBe("••••9482");
    expect(saved.masked).not.toContain("VerySecretKey");
    expect(saved.storage).toBe("preview_ephemeral_memory");
    expect(formatSavedSecretBadge(saved.masked)).toBe("Saved ••••9482");

    expect(
      formatSecretStorageNotice("Google Gemini", {
        saved: true,
        provider: "gemini",
        masked: "••••9482",
        storage: "os_keychain",
      })
    ).toEqual({
      kind: "ok",
      text: "Google Gemini: Saved ••••9482 in OS Keychain",
    });

    const ramWarning = formatSecretStorageNotice("Google Gemini", {
      saved: true,
      provider: "gemini",
      masked: "••••9482",
      storage: "session_memory_vault",
    });
    expect(ramWarning.kind).toBe("warn");
    expect(ramWarning.text).toContain("session RAM only");
    expect(ramWarning.text).not.toContain("in OS Keychain");
  });
});

describe("SessionEvent inner.event Routing, SSE Frame Parsing & Island Spacebar Guard", () => {
  it("routes SessionEvent by inner.event (not inner.type) and auto-opens approvals only from studio", () => {
    expect(
      routeBrokerSessionEvent(
        {
          event: "approval_requested",
          session_id: "s1",
          action_id: "act-9",
          nonce: "nonce-9",
          timestamp_ms: 1000,
        },
        "studio"
      )
    ).toEqual({
      refreshApprovals: true,
      autoOpenApproval: { actionId: "act-9", nonce: "nonce-9" },
    });

    expect(
      routeBrokerSessionEvent(
        {
          event: "approval_requested",
          session_id: "s1",
          action_id: "act-9",
          nonce: "nonce-9",
          timestamp_ms: 1000,
        },
        "island"
      )
    ).toEqual({
      refreshApprovals: true,
      autoOpenApproval: undefined,
    });

    expect(
      routeBrokerSessionEvent(
        {
          event: "action_executed",
          session_id: "s1",
          action_id: "act-9",
          succeeded: true,
          timestamp_ms: 1001,
        },
        "studio"
      )
    ).toEqual({ refreshReplay: true, refreshApprovals: true });

    expect(
      routeBrokerSessionEvent(
        {
          event: "preempted",
          session_id: "s1",
          reason: "Escx2",
          latency_us: 320,
          timestamp_ms: 1002,
        },
        "studio"
      )
    ).toEqual({ preempted: { reason: "Escx2" } });

    expect(
      routeBrokerSessionEvent(
        {
          event: "mode_changed",
          session_id: "s1",
          mode: "dry_run",
          timestamp_ms: 1003,
        },
        "studio"
      )
    ).toEqual({ modeChanged: "observe" });
  });

  it("parses SSE frames across both CRLF and LF delimiters and concatenates multi-line data frames", () => {
    const raw =
      'data: {"stream_event":"transcript",\r\n' +
      'data: "text":"open docs","is_final":true,"timestamp_ms":10}\r\n\r\n' +
      'data: {"stream_event":"session","event":{"event":"preempted","session_id":"s1","reason":"mouse","latency_us":400,"timestamp_ms":20}}\n\n' +
      'data: {"partial":true';

    const parsed = parseSseBuffer(raw);
    expect(parsed.events).toHaveLength(2);
    expect(parsed.events[0]).toEqual({
      stream_event: "transcript",
      text: "open docs",
      is_final: true,
      timestamp_ms: 10,
    });
    expect(parsed.events[1]).toEqual({
      stream_event: "session",
      event: {
        event: "preempted",
        session_id: "s1",
        reason: "mouse",
        latency_us: 400,
        timestamp_ms: 20,
      },
    });
    expect(parsed.remainder).toBe('data: {"partial":true');
  });

  it("does not hijack Spacebar on focused buttons, selects, links, or ARIA button controls", () => {
    expect(isInteractiveOrTypingTarget({ tagName: "BUTTON" } as unknown as EventTarget)).toBe(true);
    expect(isInteractiveOrTypingTarget({ tagName: "SELECT" } as unknown as EventTarget)).toBe(true);
    expect(isInteractiveOrTypingTarget({ tagName: "A" } as unknown as EventTarget)).toBe(true);
    expect(
      isInteractiveOrTypingTarget({
        tagName: "DIV",
        getAttribute: (name: string) => (name === "role" ? "button" : null),
      } as unknown as EventTarget)
    ).toBe(true);
    expect(
      isInteractiveOrTypingTarget({
        tagName: "DIV",
        getAttribute: () => null,
        closest: () => null,
      } as unknown as EventTarget)
    ).toBe(false);
  });
});

describe("VoicePanel Engine Switcher, Trigger Modes & Dynamic Island Talk UX", () => {
  it("switches smoothly between Local Whisper, Gemini Live, and OpenAI Realtime + trigger modes", async () => {
    expect(VOICE_ENGINE_OPTIONS.map((v) => v.id)).toEqual([
      "local_whisper",
      "gemini_live",
      "openai_realtime",
    ]);
    expect(VOICE_TRIGGER_OPTIONS.map((t) => t.id)).toEqual([
      "push_to_talk",
      "hands_free_vad",
    ]);
    expect(resolveVoiceEngineOption("gemini_live").title).toBe("Gemini Live");

    const client = new BrokerClient();
    const live = await client.setVoiceMode("gemini_live", "hands_free_vad");
    expect(live.voice_mode).toBe("gemini_live");
    expect(live.trigger_mode).toBe("hands_free_vad");

    const realtime = await client.setVoiceMode("openai_realtime", "push_to_talk");
    expect(realtime.voice_mode).toBe("openai_realtime");
    expect(realtime.trigger_mode).toBe("push_to_talk");

    const backLocal = await client.voiceStart("local_whisper", "hands_free_vad");
    expect(backLocal.listening).toBe(true);
    expect(backLocal.voice_mode).toBe("local_whisper");

    const stopped = await client.voiceStop();
    expect(stopped.listening).toBe(false);
  });

  it("produces clear Talk & Act status copy and normalizes 16-bar mic waveforms", () => {
    expect(deriveIslandTalkStatus({ activity: "idle" })).toBe(
      "Click mic or press Alt+Space to talk"
    );
    expect(deriveIslandTalkStatus({ activity: "listening" })).toBe("Listening...");
    expect(
      deriveIslandTalkStatus({ activity: "listening", lastTranscript: "scroll down" })
    ).toBe("Heard: scroll down");
    expect(deriveIslandTalkStatus({ activity: "acting" })).toBe("Acting...");
    expect(deriveIslandTalkStatus({ activity: "confirm" })).toBe("Approval needed");

    const normalized = normalizeWaveform16([20, 60, 100, 40]);
    expect(normalized).toHaveLength(16);
    for (const bar of normalized) {
      expect(bar).toBeGreaterThanOrEqual(8);
      expect(bar).toBeLessThanOrEqual(100);
    }
  });

  it("formats native Rust microphone test results and surfaces actionable offline/live errors", async () => {
    const okSummary = formatMicTestSummary({
      ok: true,
      device_name: "Logitech C270 HD Webcam",
      backend: "pipewire_subprocess",
      sample_rate: 16_000,
      channels: 1,
      duration_ms: 900,
      frames_captured: 45,
      rms_dbfs: -31.2,
      peak_dbfs: -18.5,
      peak_level_pct: 73,
      waveform_bars: [20, 35, 50, 73, 60, 44, 38, 28, 34, 48, 56, 40, 30, 26, 22, 18],
      signal_detected: true,
      message: "Microphone OK",
    });
    expect(okSummary.kind).toBe("ok");
    expect(okSummary.headline).toContain("Logitech C270");
    expect(okSummary.detail).toContain("-31.2 dBFS");

    const silentSummary = formatMicTestSummary({
      ok: true,
      device_name: "USB Mic",
      backend: "pipewire_subprocess",
      sample_rate: 16_000,
      channels: 1,
      duration_ms: 900,
      frames_captured: 45,
      rms_dbfs: -96.0,
      peak_dbfs: -96.0,
      peak_level_pct: 0,
      waveform_bars: Array(16).fill(8),
      signal_detected: false,
      message: "Near silent",
    });
    expect(silentSummary.kind).toBe("warn");
    expect(silentSummary.detail).toContain("mute switch");

    const errSummary = formatMicTestSummary({
      ok: false,
      device_name: "None",
      backend: "none",
      sample_rate: 16_000,
      channels: 1,
      duration_ms: 0,
      frames_captured: 0,
      rms_dbfs: -96.0,
      peak_dbfs: -96.0,
      peak_level_pct: 0,
      waveform_bars: Array(16).fill(8),
      signal_detected: false,
      message: "No physical microphone detected",
      error: "No physical microphone detected",
    });
    expect(errSummary.kind).toBe("err");
    expect(errSummary.detail).toContain("No physical microphone");

    // Offline BrokerClient.testMicrophone returns a clear actionable error (never WebKit NotAllowedError).
    const client = new BrokerClient();
    const offlineTest = await client.testMicrophone();
    expect(offlineTest.ok).toBe(false);
    expect(offlineTest.error).toContain("symbiosis up");
    expect(offlineTest.error).not.toMatch(/not allowed by the user agent/i);

    const offlineDevices = await client.listVoiceDevices();
    expect(offlineDevices.devices).toEqual([]);
  });

  it("routes live HTTP Quick Test Mic, commands, providers, and safety mode with error propagation", async () => {
    const originalFetch = globalThis.fetch;
    const calls: { url: string; method: string; auth: string | null }[] = [];

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      calls.push({ url, method, auth: headers.get("Authorization") });

      if (url.endsWith("/v1/voice/test-mic")) {
        return new Response(
          JSON.stringify({
            ok: true,
            device_name: "Logitech C270",
            backend: "pipewire_subprocess",
            sample_rate: 16_000,
            channels: 1,
            duration_ms: 900,
            frames_captured: 45,
            rms_dbfs: -33.0,
            peak_dbfs: -19.0,
            peak_level_pct: 72,
            waveform_bars: Array(16).fill(42),
            signal_detected: true,
            message: "Microphone OK: Logitech C270",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/v1/session/command")) {
        return new Response(
          JSON.stringify({
            action_id: "act-live-1",
            risk_tier: "standard",
            allowed: true,
            requires_human_approval: false,
            executed: true,
            verdict: "Executed via live broker",
            reasons: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/v1/safety")) {
        return new Response(
          JSON.stringify({
            safety: {
              mode: "confirm_risky",
              confirm_send: true,
              confirm_new_recipient: true,
              confirm_system_settings: false,
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/v1/voice/start")) {
        return new Response("broker busy", { status: 503 });
      }
      return new Response("{}", { status: 200 });
    }) as typeof fetch;

    try {
      const client = new BrokerClient();
      (client as unknown as { connection: unknown }).connection = {
        host: "127.0.0.1",
        port: 47788,
        token: "tok-live-test",
        base_url: "http://127.0.0.1:47788",
        ws_url: "ws://127.0.0.1:47788/v1/events",
        protocol_version: "0.1.0",
        pid: 99,
      };

      const mic = await client.testMicrophone(undefined, 900);
      expect(mic.ok).toBe(true);
      expect(mic.device_name).toBe("Logitech C270");
      expect(mic.frames_captured).toBe(45);

      const cmd = await client.submitCommand("scroll down", "Firefox");
      expect(cmd.executed).toBe(true);
      expect(cmd.action_id).toBe("act-live-1");

      const safety = await client.updateSafetySettings({ mode: "confirm_risky" });
      expect(safety.mode).toBe("confirm_risky");
      expect(safety.confirm_outbound_messages).toBe(true);

      // Broker errors must propagate cleanly (never silently swallowed into fake success).
      await expect(client.voiceStart("local_whisper", "push_to_talk")).rejects.toThrow(
        /Broker 503/
      );

      expect(calls.every((c) => c.auth === "Bearer tok-live-test")).toBe(true);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("defaults to hands_free_vad with talk-back enabled, zero dummy transcripts, and parses voice_state SSE", async () => {
    const client = new BrokerClient();
    const initialVoice = await client.getVoiceStatus();
    expect(initialVoice.trigger_mode).toBe("hands_free_vad");
    expect(initialVoice.talkback_enabled).toBe(true);
    expect(initialVoice.last_transcript).toBeNull();
    expect(initialVoice.status).not.toContain("Scroll down and open the next tab");

    const muted = await client.setVoiceMode("gemini_live", "hands_free_vad", false);
    expect(muted.voice_mode).toBe("gemini_live");
    expect(muted.talkback_enabled).toBe(false);

    const sse = parseSseBuffer(
      'data: {"stream_event":"voice_state","state":"hearing","detail":"Hearing: open Thunderbird","timestamp_ms":100}\n\n' +
        'data: {"stream_event":"assistant_transcript","text":"Opening Thunderbird.","is_final":true,"timestamp_ms":120}\n\n' +
        'data: {"stream_event":"voice_state","state":"reconnecting","detail":"Reconnecting voice (1/3)…","timestamp_ms":130}\n\n' +
        'data: {"stream_event":"voice_state","state":"error","detail":"WS 1008","error":"Gemini Live WebSocket closed (1008)","timestamp_ms":140}\n\n'
    );
    expect(sse.events).toHaveLength(4);
    expect(sse.events[0]).toMatchObject({
      stream_event: "voice_state",
      state: "hearing",
      detail: "Hearing: open Thunderbird",
    });
    expect(sse.events[1]).toMatchObject({
      stream_event: "assistant_transcript",
      text: "Opening Thunderbird.",
      is_final: true,
    });
    expect(sse.events[2]).toMatchObject({
      stream_event: "voice_state",
      state: "reconnecting",
      detail: "Reconnecting voice (1/3)…",
    });
    expect(sse.events[3]).toMatchObject({
      stream_event: "voice_state",
      state: "error",
      error: "Gemini Live WebSocket closed (1008)",
    });
  });
});
