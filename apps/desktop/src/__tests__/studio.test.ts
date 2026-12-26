import { describe, expect, it } from "vitest";
import {
  LIQUID_GLASS_PRESETS,
  buildThemeCssVars,
  exportThemeJson,
  fromWireThemeSpec,
  importThemeJson,
  presetById,
  toWireThemeSpec,
} from "../theme";
import { buildLatencyStages, totalLatency } from "../components/ReplayPanel";
import { BrokerClient } from "../lib/brokerClient";
import type { ReplayStep } from "../types";

describe("Liquid Glass Theme Engine & JSON Import/Export", () => {
  it("exports and re-imports all five presets losslessly", () => {
    expect(LIQUID_GLASS_PRESETS).toHaveLength(5);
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

  it("imports broker wire snake_case ThemeSpec and rejects malformed colors", () => {
    const aurora = presetById("aurora");
    const wire = toWireThemeSpec(aurora);
    const parsed = importThemeJson(JSON.stringify(wire));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.theme.accentHex).toBe(aurora.accentHex);
      expect(parsed.theme.preset).toBe("aurora");
    }

    const roundTrip = fromWireThemeSpec(wire, "#EC4899");
    expect(roundTrip.secondaryHex).toBe("#EC4899");
    const vars = buildThemeCssVars(roundTrip) as Record<string, string>;
    expect(vars["--lg-accent"]).toBe(aurora.accentHex);
    expect(vars["--lg-secondary"]).toBe("#EC4899");

    const invalid = importThemeJson(JSON.stringify({ accentHex: "not-hex", surfaceHex: "#000000" }));
    expect(invalid.ok).toBe(false);
    expect(importThemeJson("{invalid").ok).toBe(false);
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

describe("BrokerClient Standalone Safety & Emergency Stop Simulation", () => {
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
