import type { CSSProperties } from "react";
import type { ThemeMode, ThemePresetId, ThemeSpec, WireThemeSpec } from "./types";

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export const LIQUID_GLASS_PRESETS: ThemeSpec[] = [
  {
    preset: "clear_liquid",
    label: "Clear Liquid",
    mode: "light",
    accentHex: "#0EA5E9",
    secondaryHex: "#6366F1",
    surfaceHex: "#F8FAFC",
    textHex: "#0F172A",
    glass: {
      surfaceOpacity: 0.62,
      blurRadiusPx: 28,
      borderOpacity: 0.45,
      glowIntensity: 0.28,
    },
  },
  {
    preset: "obsidian_glass",
    label: "Obsidian Glass",
    mode: "dark",
    accentHex: "#34D399",
    secondaryHex: "#38BDF8",
    surfaceHex: "#0B0F17",
    textHex: "#F4F4F5",
    glass: {
      surfaceOpacity: 0.56,
      blurRadiusPx: 26,
      borderOpacity: 0.24,
      glowIntensity: 0.35,
    },
  },
  {
    preset: "aurora",
    label: "Aurora",
    mode: "dark",
    accentHex: "#2DD4BF",
    secondaryHex: "#A855F7",
    surfaceHex: "#08141E",
    textHex: "#ECFEFF",
    glass: {
      surfaceOpacity: 0.52,
      blurRadiusPx: 30,
      borderOpacity: 0.28,
      glowIntensity: 0.48,
    },
  },
  {
    preset: "solar",
    label: "Solar",
    mode: "light",
    accentHex: "#F59E0B",
    secondaryHex: "#FB7185",
    surfaceHex: "#FFFBEB",
    textHex: "#1C1917",
    glass: {
      surfaceOpacity: 0.68,
      blurRadiusPx: 22,
      borderOpacity: 0.38,
      glowIntensity: 0.32,
    },
  },
  {
    preset: "midnight",
    label: "Midnight",
    mode: "dark",
    accentHex: "#818CF8",
    secondaryHex: "#22D3EE",
    surfaceHex: "#090B1A",
    textHex: "#EEF2FF",
    glass: {
      surfaceOpacity: 0.6,
      blurRadiusPx: 28,
      borderOpacity: 0.26,
      glowIntensity: 0.42,
    },
  },
];

export function presetById(id: ThemePresetId): ThemeSpec {
  return (
    LIQUID_GLASS_PRESETS.find((p) => p.preset === id) ?? LIQUID_GLASS_PRESETS[1]
  );
}

export function isValidHexColor(hex: string): boolean {
  return HEX_COLOR_RE.test(hex.trim());
}

export function toWireThemeSpec(theme: ThemeSpec): WireThemeSpec {
  return {
    preset: theme.preset,
    mode: theme.mode,
    accent_hex: theme.accentHex,
    surface_hex: theme.surfaceHex,
    text_hex: theme.textHex,
    glass: {
      surface_opacity: Number(theme.glass.surfaceOpacity.toFixed(3)),
      blur_radius_px: Math.round(theme.glass.blurRadiusPx),
      border_opacity: Number(theme.glass.borderOpacity.toFixed(3)),
      glow_intensity: Number(theme.glass.glowIntensity.toFixed(3)),
    },
  };
}

export function fromWireThemeSpec(wire: WireThemeSpec, fallbackSecondary?: string): ThemeSpec {
  const matched = LIQUID_GLASS_PRESETS.find((p) => p.preset === wire.preset);
  return {
    preset: wire.preset,
    label: matched?.label ?? "Custom Liquid",
    mode: wire.mode,
    accentHex: wire.accent_hex,
    secondaryHex: fallbackSecondary ?? matched?.secondaryHex ?? "#38BDF8",
    surfaceHex: wire.surface_hex,
    textHex: wire.text_hex,
    glass: {
      surfaceOpacity: wire.glass.surface_opacity,
      blurRadiusPx: wire.glass.blur_radius_px,
      borderOpacity: wire.glass.border_opacity,
      glowIntensity: wire.glass.glow_intensity,
    },
  };
}

/** Exports a shareable Liquid Glass JSON payload compatible with both Studio and broker wire specs. */
export function exportThemeJson(theme: ThemeSpec): string {
  return JSON.stringify(
    {
      schema: "symbiosis.theme.v1",
      preset: theme.preset,
      label: theme.label,
      mode: theme.mode,
      accentHex: theme.accentHex,
      secondaryHex: theme.secondaryHex,
      surfaceHex: theme.surfaceHex,
      textHex: theme.textHex,
      glass: {
        surfaceOpacity: Number(theme.glass.surfaceOpacity.toFixed(3)),
        blurRadiusPx: Math.round(theme.glass.blurRadiusPx),
        borderOpacity: Number(theme.glass.borderOpacity.toFixed(3)),
        glowIntensity: Number(theme.glass.glowIntensity.toFixed(3)),
      },
    },
    null,
    2
  );
}

const VALID_MODES: ThemeMode[] = ["light", "dark", "system"];
const VALID_PRESETS: ThemePresetId[] = [
  "clear_liquid",
  "obsidian_glass",
  "aurora",
  "solar",
  "midnight",
  "custom",
];

/** Validates and parses a JSON theme payload (accepts both Studio camelCase and wire snake_case). */
export function importThemeJson(
  raw: string
): { ok: true; theme: ThemeSpec } | { ok: false; error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, error: "Invalid JSON syntax" };
  }

  if (!parsed || typeof parsed !== "object") {
    return { ok: false, error: "Theme payload must be a JSON object" };
  }

  const obj = parsed as Record<string, unknown>;
  const presetRaw = typeof obj.preset === "string" ? (obj.preset as ThemePresetId) : "custom";
  const preset: ThemePresetId = VALID_PRESETS.includes(presetRaw) ? presetRaw : "custom";
  const base = presetById(preset === "custom" ? "obsidian_glass" : preset);

  const modeRaw = typeof obj.mode === "string" ? (obj.mode as ThemeMode) : base.mode;
  if (!VALID_MODES.includes(modeRaw)) {
    return { ok: false, error: `Invalid mode '${String(obj.mode)}' (expected light, dark, or system)` };
  }

  const accentHex = String(obj.accentHex ?? obj.accent_hex ?? "").trim().toUpperCase();
  const surfaceHex = String(obj.surfaceHex ?? obj.surface_hex ?? "").trim().toUpperCase();
  const textHex = String(obj.textHex ?? obj.text_hex ?? base.textHex).trim().toUpperCase();
  const secondaryHex = String(obj.secondaryHex ?? obj.secondary_hex ?? base.secondaryHex)
    .trim()
    .toUpperCase();

  if (!isValidHexColor(accentHex)) {
    return { ok: false, error: "accentHex must be a #RRGGBB hex color" };
  }
  if (!isValidHexColor(surfaceHex)) {
    return { ok: false, error: "surfaceHex must be a #RRGGBB hex color" };
  }
  if (!isValidHexColor(textHex)) {
    return { ok: false, error: "textHex must be a #RRGGBB hex color" };
  }
  if (!isValidHexColor(secondaryHex)) {
    return { ok: false, error: "secondaryHex must be a #RRGGBB hex color" };
  }

  const glassObj =
    obj.glass && typeof obj.glass === "object"
      ? (obj.glass as Record<string, unknown>)
      : {};

  const surfaceOpacity = clampNum(
    glassObj.surfaceOpacity ?? glassObj.surface_opacity,
    0.15,
    0.95,
    base.glass.surfaceOpacity
  );
  const blurRadiusPx = Math.round(
    clampNum(glassObj.blurRadiusPx ?? glassObj.blur_radius_px, 0, 64, base.glass.blurRadiusPx)
  );
  const borderOpacity = clampNum(
    glassObj.borderOpacity ?? glassObj.border_opacity,
    0.05,
    0.95,
    base.glass.borderOpacity
  );
  const glowIntensity = clampNum(
    glassObj.glowIntensity ?? glassObj.glow_intensity,
    0,
    1,
    base.glass.glowIntensity
  );

  return {
    ok: true,
    theme: {
      preset,
      label: typeof obj.label === "string" && obj.label.trim() ? obj.label.trim() : "Imported Liquid",
      mode: modeRaw,
      accentHex,
      secondaryHex,
      surfaceHex,
      textHex,
      glass: {
        surfaceOpacity,
        blurRadiusPx,
        borderOpacity,
        glowIntensity,
      },
    },
  };
}

function clampNum(raw: unknown, min: number, max: number, fallback: number): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return fallback;
  return Math.max(min, Math.min(max, raw));
}

export function resolveIsLight(theme: ThemeSpec): boolean {
  if (theme.mode === "light") return true;
  if (theme.mode === "dark") return false;
  if (typeof window !== "undefined" && window.matchMedia) {
    return window.matchMedia("(prefers-color-scheme: light)").matches;
  }
  return false;
}

function hexToRgbTriplet(hex: string, fallback: string): string {
  const clean = hex.replace("#", "").trim();
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return fallback;
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  return `${r}, ${g}, ${b}`;
}

export function buildThemeCssVars(theme: ThemeSpec): CSSProperties {
  const isLight = resolveIsLight(theme);
  const accentRgb = hexToRgbTriplet(theme.accentHex, "52, 211, 153");
  const secondaryRgb = hexToRgbTriplet(theme.secondaryHex, "56, 189, 248");
  const surfaceRgb = hexToRgbTriplet(
    theme.surfaceHex,
    isLight ? "248, 250, 252" : "11, 15, 23"
  );
  const borderRgb = isLight ? "15, 23, 42" : "255, 255, 255";

  return {
    "--lg-accent": theme.accentHex,
    "--lg-accent-rgb": accentRgb,
    "--lg-secondary": theme.secondaryHex,
    "--lg-secondary-rgb": secondaryRgb,
    "--lg-surface-rgb": surfaceRgb,
    "--lg-border-rgb": borderRgb,
    "--lg-surface-opacity": String(theme.glass.surfaceOpacity),
    "--lg-blur": `${theme.glass.blurRadiusPx}px`,
    "--lg-border-opacity": String(theme.glass.borderOpacity),
    "--lg-glow-intensity": String(theme.glass.glowIntensity),
    "--lg-specular-opacity": isLight ? "0.65" : "0.14",
    "--lg-shadow-opacity": isLight ? "0.14" : "0.52",
  } as CSSProperties;
}
