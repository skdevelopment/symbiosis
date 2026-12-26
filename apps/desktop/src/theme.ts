import type { CSSProperties } from "react";
import type { ThemePresetId, ThemeSpec, WireThemeSpec } from "./types";

export const LIQUID_GLASS_PRESETS: ThemeSpec[] = [
  {
    preset: "clear_liquid",
    label: "Clear Liquid",
    mode: "light",
    accentHex: "#0EA5E9",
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

export function fromWireThemeSpec(wire: WireThemeSpec): ThemeSpec {
  const matched = LIQUID_GLASS_PRESETS.find((p) => p.preset === wire.preset);
  return {
    preset: wire.preset,
    label: matched?.label ?? "Custom Liquid",
    mode: wire.mode,
    accentHex: wire.accent_hex,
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
  const surfaceRgb = hexToRgbTriplet(
    theme.surfaceHex,
    isLight ? "248, 250, 252" : "11, 15, 23"
  );
  const borderRgb = isLight ? "15, 23, 42" : "255, 255, 255";

  return {
    "--lg-accent": theme.accentHex,
    "--lg-accent-rgb": accentRgb,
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
