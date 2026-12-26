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

function parseHexRgb(hex: string): [number, number, number] | null {
  const clean = hex.replace("#", "").trim();
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return null;
  return [
    Number.parseInt(clean.slice(0, 2), 16),
    Number.parseInt(clean.slice(2, 4), 16),
    Number.parseInt(clean.slice(4, 6), 16),
  ];
}

function rgbToHex(r: number, g: number, b: number): string {
  const clampByte = (v: number) => Math.max(0, Math.min(255, Math.round(v)));
  return (
    "#" +
    [clampByte(r), clampByte(g), clampByte(b)]
      .map((n) => n.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase()
  );
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const toLinear = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

/** Computes WCAG 2.1 contrast ratio between two `#RRGGBB` hex colors (range `1..21`). */
export function contrastRatio(hexA: string, hexB: string): number {
  const rgbA = parseHexRgb(hexA);
  const rgbB = parseHexRgb(hexB);
  if (!rgbA || !rgbB) return 1;
  const lumA = relativeLuminance(rgbA);
  const lumB = relativeLuminance(rgbB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}

/**
 * Derives an accessible foreground ink color (`--lg-accent-ink`) from `accentHex` that
 * meets WCAG AA (`>= 4.5:1`) against `surfaceHex` on both light and dark glass surfaces.
 */
export function computeAccessibleAccentInk(
  accentHex: string,
  surfaceHex: string,
  isLight: boolean
): string {
  const targetRatio = 4.6;
  const surface = parseHexRgb(surfaceHex)
    ? surfaceHex
    : isLight
      ? "#F8FAFC"
      : "#0B0F17";
  const accentRgb = parseHexRgb(accentHex);
  if (!accentRgb) return isLight ? "#0369A1" : "#34D399";

  if (contrastRatio(accentHex, surface) >= targetRatio) {
    return accentHex.toUpperCase();
  }

  // Blend toward deep slate/ink on light mode or bright tint on dark mode until AA passes.
  const target: [number, number, number] = isLight ? [15, 23, 42] : [248, 250, 252];
  for (let step = 1; step <= 40; step += 1) {
    const t = step / 40;
    const candidate = rgbToHex(
      accentRgb[0] + (target[0] - accentRgb[0]) * t,
      accentRgb[1] + (target[1] - accentRgb[1]) * t,
      accentRgb[2] + (target[2] - accentRgb[2]) * t
    );
    if (contrastRatio(candidate, surface) >= targetRatio) {
      return candidate;
    }
  }
  return rgbToHex(target[0], target[1], target[2]);
}

function hexToRgbTriplet(hex: string, fallback: string): string {
  const rgb = parseHexRgb(hex);
  if (!rgb) return fallback;
  return `${rgb[0]}, ${rgb[1]}, ${rgb[2]}`;
}

export function buildThemeCssVars(theme: ThemeSpec): CSSProperties {
  const isLight = resolveIsLight(theme);
  const accentRgb = hexToRgbTriplet(theme.accentHex, "52, 211, 153");
  const secondaryRgb = hexToRgbTriplet(theme.secondaryHex, "56, 189, 248");
  const surfaceHex = isValidHexColor(theme.surfaceHex)
    ? theme.surfaceHex
    : isLight
      ? "#F8FAFC"
      : "#0B0F17";
  const surfaceRgb = hexToRgbTriplet(
    surfaceHex,
    isLight ? "248, 250, 252" : "11, 15, 23"
  );
  const textHex = isValidHexColor(theme.textHex)
    ? theme.textHex.toUpperCase()
    : isLight
      ? "#0F172A"
      : "#F4F4F5";
  const borderRgb = isLight ? "15, 23, 42" : "255, 255, 255";
  const accentInk = computeAccessibleAccentInk(theme.accentHex, surfaceHex, isLight);
  const secondaryInk = computeAccessibleAccentInk(theme.secondaryHex, surfaceHex, isLight);

  return {
    "--lg-accent": theme.accentHex,
    "--lg-accent-ink": accentInk,
    "--lg-accent-rgb": accentRgb,
    "--lg-secondary": theme.secondaryHex,
    "--lg-secondary-ink": secondaryInk,
    "--lg-secondary-rgb": secondaryRgb,
    "--lg-surface-rgb": surfaceRgb,
    "--lg-text": textHex,
    "--lg-border-rgb": borderRgb,
    "--lg-surface-opacity": String(theme.glass.surfaceOpacity),
    "--lg-blur": `${theme.glass.blurRadiusPx}px`,
    "--lg-border-opacity": String(theme.glass.borderOpacity),
    "--lg-glow-intensity": String(theme.glass.glowIntensity),
    "--lg-specular-opacity": isLight ? "0.65" : "0.14",
    "--lg-shadow-opacity": isLight ? "0.14" : "0.52",
  } as CSSProperties;
}
