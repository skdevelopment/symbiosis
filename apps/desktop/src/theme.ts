import type { CSSProperties } from "react";
import type {
  FontFamilyId,
  GlassParams,
  IslandAnchor,
  IslandPreferences,
  ThemeMode,
  ThemePresetId,
  ThemeSpec,
  UiStyleId,
  WireThemePresetId,
  WireThemeSpec,
} from "./types";

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export const DEFAULT_ISLAND_PREFERENCES: IslandPreferences = {
  anchor: "top-center",
  autoHide: true,
  edgeHover: true,
};

export interface FontOption {
  id: FontFamilyId;
  label: string;
  sample: string;
  cssFamily: string;
}

export const FONT_OPTIONS: FontOption[] = [
  {
    id: "inter",
    label: "Inter",
    sample: "Clean & balanced UI",
    cssFamily: '"Inter", "Inter Variable", -apple-system, BlinkMacSystemFont, sans-serif',
  },
  {
    id: "plus_jakarta_sans",
    label: "Plus Jakarta Sans",
    sample: "Friendly geometric",
    cssFamily: '"Plus Jakarta Sans", "Inter", sans-serif',
  },
  {
    id: "dm_sans",
    label: "DM Sans",
    sample: "Crisp modern grotesk",
    cssFamily: '"DM Sans", "Inter", sans-serif',
  },
  {
    id: "space_grotesk",
    label: "Space Grotesk",
    sample: "Expressive studio",
    cssFamily: '"Space Grotesk", "Inter", sans-serif',
  },
  {
    id: "system_sans",
    label: "System Sans",
    sample: "Native OS default",
    cssFamily:
      '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, Cantarell, sans-serif',
  },
  {
    id: "jetbrains_mono",
    label: "JetBrains Mono",
    sample: "Precision monospace",
    cssFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, monospace',
  },
];

export interface UiStyleOption {
  id: UiStyleId;
  label: string;
  description: string;
  radiusCss: string;
}

export const UI_STYLE_OPTIONS: UiStyleOption[] = [
  {
    id: "vega",
    label: "Vega",
    description: "Classic crisp shadcn look (default)",
    radiusCss: "0.625rem",
  },
  {
    id: "maia",
    label: "Maia",
    description: "Softer, rounded surfaces",
    radiusCss: "1rem",
  },
  {
    id: "nova",
    label: "Nova",
    description: "Compact, high-density layout",
    radiusCss: "0.425rem",
  },
];

export interface AccentSwatch {
  label: string;
  hex: string;
  secondaryHex: string;
}

export const ACCENT_SWATCHES: AccentSwatch[] = [
  { label: "Emerald", hex: "#34D399", secondaryHex: "#38BDF8" },
  { label: "Sky", hex: "#38BDF8", secondaryHex: "#818CF8" },
  { label: "Indigo", hex: "#7AA2F7", secondaryHex: "#BB9AF7" },
  { label: "Mauve", hex: "#CBA6F7", secondaryHex: "#F5C2E7" },
  { label: "Rose", hex: "#F472B6", secondaryHex: "#FB7185" },
  { label: "Amber", hex: "#F59E0B", secondaryHex: "#FB923C" },
  { label: "Orange", hex: "#FE8019", secondaryHex: "#FABD2F" },
  { label: "Frost", hex: "#88C0D0", secondaryHex: "#81A1C1" },
];

export const ISLAND_ANCHOR_OPTIONS: { id: IslandAnchor; label: string }[] = [
  { id: "top-center", label: "Top Center" },
  { id: "top-left", label: "Top Left" },
  { id: "top-right", label: "Top Right" },
  { id: "bottom-center", label: "Bottom Center" },
];

/** Computes Liquid Glass optical parameters from a single 0..100 slider value. */
export function glassParamsFromLevel(level: number, isLight: boolean): GlassParams {
  const clamped = Math.max(0, Math.min(100, Math.round(level)));
  const t = clamped / 100;
  // 0% => Solid shadcn (opaque surface, 0 blur, subtle border, 0 glow)
  // 100% => Crystal Frosted Glass (translucent surface, 34px blur, specular border & glow)
  const surfaceOpacity = isLight
    ? Number((1.0 - t * 0.44).toFixed(3)) // 1.0 -> 0.56
    : Number((1.0 - t * 0.54).toFixed(3)); // 1.0 -> 0.46
  const blurRadiusPx = Math.round(t * 34);
  const borderOpacity = isLight
    ? Number((0.12 + t * 0.28).toFixed(3))
    : Number((0.12 + t * 0.22).toFixed(3));
  const glowIntensity = Number((t * 0.52).toFixed(3));
  return {
    surfaceOpacity,
    blurRadiusPx,
    borderOpacity,
    glowIntensity,
  };
}

/** Approximates a 0..100 glassLevel from raw GlassParams (for imported/broker themes). */
export function glassLevelFromParams(glass: GlassParams): number {
  const blurNorm = Math.max(0, Math.min(1, glass.blurRadiusPx / 34));
  const opacityNorm = Math.max(0, Math.min(1, (1.0 - glass.surfaceOpacity) / 0.5));
  return Math.round(((blurNorm * 0.65 + opacityNorm * 0.35) * 100));
}

/** 8 Owner-Approved Preloaded Theme Presets (Dark & Light). */
export const THEME_PRESETS: ThemeSpec[] = [
  {
    preset: "obsidian_glass",
    label: "Obsidian Glass",
    mode: "dark",
    accentHex: "#34D399",
    secondaryHex: "#38BDF8",
    surfaceHex: "#0B0F17",
    cardHex: "#111827",
    mutedHex: "#1E293B",
    textHex: "#F4F4F5",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 60,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(60, false),
  },
  {
    preset: "tokyo_night",
    label: "Tokyo Night",
    mode: "dark",
    accentHex: "#7AA2F7",
    secondaryHex: "#BB9AF7",
    surfaceHex: "#1A1B26",
    cardHex: "#24283B",
    mutedHex: "#292E42",
    textHex: "#C0CAF5",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 50,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(50, false),
  },
  {
    preset: "catppuccin_mocha",
    label: "Catppuccin Mocha",
    mode: "dark",
    accentHex: "#CBA6F7",
    secondaryHex: "#89B4FA",
    surfaceHex: "#1E1E2E",
    cardHex: "#27273A",
    mutedHex: "#313244",
    textHex: "#CDD6F4",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 50,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(50, false),
  },
  {
    preset: "catppuccin_latte",
    label: "Catppuccin Latte",
    mode: "light",
    accentHex: "#8839EF",
    secondaryHex: "#1E66F5",
    surfaceHex: "#EFF1F5",
    cardHex: "#FFFFFF",
    mutedHex: "#E6E9EF",
    textHex: "#4C4F69",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 45,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(45, true),
  },
  {
    preset: "nord",
    label: "Nord",
    mode: "dark",
    accentHex: "#88C0D0",
    secondaryHex: "#81A1C1",
    surfaceHex: "#2E3440",
    cardHex: "#3B4252",
    mutedHex: "#434C5E",
    textHex: "#ECEFF4",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 45,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(45, false),
  },
  {
    preset: "rose_pine",
    label: "Rosé Pine",
    mode: "dark",
    accentHex: "#EBBCBA",
    secondaryHex: "#C4A7E7",
    surfaceHex: "#191724",
    cardHex: "#1F1D2E",
    mutedHex: "#26233A",
    textHex: "#E0DEF4",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 55,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(55, false),
  },
  {
    preset: "gruvbox",
    label: "Gruvbox",
    mode: "dark",
    accentHex: "#FE8019",
    secondaryHex: "#FABD2F",
    surfaceHex: "#282828",
    cardHex: "#32302F",
    mutedHex: "#3C3836",
    textHex: "#EBDBB2",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 35,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(35, false),
  },
  {
    preset: "pure_light",
    label: "Pure Light",
    mode: "light",
    accentHex: "#2563EB",
    secondaryHex: "#0EA5E9",
    surfaceHex: "#F8FAFC",
    cardHex: "#FFFFFF",
    mutedHex: "#F1F5F9",
    textHex: "#0F172A",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 30,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: glassParamsFromLevel(30, true),
  },
];

/** Backwards-compatible alias for legacy tests and consumers. */
export const LIQUID_GLASS_PRESETS: ThemeSpec[] = THEME_PRESETS;

const LEGACY_WIRE_PRESET_MAP: Record<string, ThemeSpec> = {
  clear_liquid: {
    preset: "clear_liquid",
    label: "Clear Liquid",
    mode: "light",
    accentHex: "#0EA5E9",
    secondaryHex: "#6366F1",
    surfaceHex: "#F8FAFC",
    cardHex: "#FFFFFF",
    mutedHex: "#F1F5F9",
    textHex: "#0F172A",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 65,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: {
      surfaceOpacity: 0.62,
      blurRadiusPx: 28,
      borderOpacity: 0.45,
      glowIntensity: 0.28,
    },
  },
  aurora: {
    preset: "aurora",
    label: "Aurora",
    mode: "dark",
    accentHex: "#2DD4BF",
    secondaryHex: "#A855F7",
    surfaceHex: "#08141E",
    cardHex: "#0E1D2B",
    mutedHex: "#15283B",
    textHex: "#ECFEFF",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 72,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: {
      surfaceOpacity: 0.52,
      blurRadiusPx: 30,
      borderOpacity: 0.28,
      glowIntensity: 0.48,
    },
  },
  solar: {
    preset: "solar",
    label: "Solar",
    mode: "light",
    accentHex: "#F59E0B",
    secondaryHex: "#FB7185",
    surfaceHex: "#FFFBEB",
    cardHex: "#FFFFFF",
    mutedHex: "#FEF3C7",
    textHex: "#1C1917",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 55,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: {
      surfaceOpacity: 0.68,
      blurRadiusPx: 22,
      borderOpacity: 0.38,
      glowIntensity: 0.32,
    },
  },
  midnight: {
    preset: "midnight",
    label: "Midnight",
    mode: "dark",
    accentHex: "#818CF8",
    secondaryHex: "#22D3EE",
    surfaceHex: "#090B1A",
    cardHex: "#11142B",
    mutedHex: "#1B1F3F",
    textHex: "#EEF2FF",
    fontFamily: "inter",
    uiStyle: "vega",
    glassLevel: 65,
    island: { ...DEFAULT_ISLAND_PREFERENCES },
    glass: {
      surfaceOpacity: 0.6,
      blurRadiusPx: 28,
      borderOpacity: 0.26,
      glowIntensity: 0.42,
    },
  },
};

const WIRE_PRESET_SET = new Set<WireThemePresetId>([
  "clear_liquid",
  "obsidian_glass",
  "aurora",
  "solar",
  "midnight",
  "custom",
]);

export function presetById(id: ThemePresetId): ThemeSpec {
  const found = THEME_PRESETS.find((p) => p.preset === id) ?? LEGACY_WIRE_PRESET_MAP[id];
  const base = found ?? THEME_PRESETS[0];
  return {
    ...base,
    glass: { ...base.glass },
    island: { ...(base.island ?? DEFAULT_ISLAND_PREFERENCES) },
  };
}

export function fontOptionById(id?: FontFamilyId): FontOption {
  return FONT_OPTIONS.find((f) => f.id === id) ?? FONT_OPTIONS[0];
}

export function uiStyleOptionById(id?: UiStyleId): UiStyleOption {
  return UI_STYLE_OPTIONS.find((s) => s.id === id) ?? UI_STYLE_OPTIONS[0];
}

export function isValidHexColor(hex: string): boolean {
  return HEX_COLOR_RE.test(hex.trim());
}

/**
 * Converts a rich Studio ThemeSpec into the strict `symbiosis_protocol::ThemeSpec`
 * wire format accepted by `symbiosis-broker` (`PUT /v1/theme`).
 */
export function toWireThemeSpec(theme: ThemeSpec): WireThemeSpec {
  const wirePreset: WireThemePresetId = WIRE_PRESET_SET.has(theme.preset as WireThemePresetId)
    ? (theme.preset as WireThemePresetId)
    : "custom";
  return {
    preset: wirePreset,
    mode: theme.mode,
    accent_hex: theme.accentHex,
    surface_hex: theme.surfaceHex,
    text_hex: theme.textHex,
    glass: {
      surface_opacity: Number(Math.max(0.05, Math.min(1.0, theme.glass.surfaceOpacity)).toFixed(3)),
      blur_radius_px: Math.max(0, Math.min(64, Math.round(theme.glass.blurRadiusPx))),
      border_opacity: Number(Math.max(0, Math.min(1.0, theme.glass.borderOpacity)).toFixed(3)),
      glow_intensity: Number(Math.max(0, Math.min(1.0, theme.glass.glowIntensity)).toFixed(3)),
    },
  };
}

export function fromWireThemeSpec(
  wire: WireThemeSpec,
  fallbackSecondary?: string,
  preservePrefs?: Partial<Pick<ThemeSpec, "preset" | "label" | "fontFamily" | "uiStyle" | "glassLevel" | "island" | "cardHex" | "mutedHex">>
): ThemeSpec {
  const byColors = THEME_PRESETS.find(
    (p) =>
      p.surfaceHex.toUpperCase() === wire.surface_hex.toUpperCase() &&
      p.accentHex.toUpperCase() === wire.accent_hex.toUpperCase()
  );
  const byWirePreset =
    THEME_PRESETS.find((p) => p.preset === wire.preset) ?? LEGACY_WIRE_PRESET_MAP[wire.preset];
  const matched = byColors ?? byWirePreset;

  const glass: GlassParams = {
    surfaceOpacity: wire.glass.surface_opacity,
    blurRadiusPx: wire.glass.blur_radius_px,
    borderOpacity: wire.glass.border_opacity,
    glowIntensity: wire.glass.glow_intensity,
  };

  return {
    preset: preservePrefs?.preset ?? matched?.preset ?? wire.preset,
    label: preservePrefs?.label ?? matched?.label ?? "Custom Theme",
    mode: wire.mode,
    accentHex: wire.accent_hex,
    secondaryHex: fallbackSecondary ?? matched?.secondaryHex ?? "#38BDF8",
    surfaceHex: wire.surface_hex,
    cardHex: preservePrefs?.cardHex ?? matched?.cardHex,
    mutedHex: preservePrefs?.mutedHex ?? matched?.mutedHex,
    textHex: wire.text_hex,
    fontFamily: preservePrefs?.fontFamily ?? matched?.fontFamily ?? "inter",
    uiStyle: preservePrefs?.uiStyle ?? matched?.uiStyle ?? "vega",
    glassLevel: preservePrefs?.glassLevel ?? glassLevelFromParams(glass),
    island: preservePrefs?.island ?? matched?.island ?? { ...DEFAULT_ISLAND_PREFERENCES },
    glass,
  };
}

/** Exports a shareable theme JSON payload compatible with Studio and broker wire specs. */
export function exportThemeJson(theme: ThemeSpec): string {
  return JSON.stringify(
    {
      schema: "symbiosis.theme.v2",
      preset: theme.preset,
      label: theme.label,
      mode: theme.mode,
      accentHex: theme.accentHex,
      secondaryHex: theme.secondaryHex,
      surfaceHex: theme.surfaceHex,
      cardHex: theme.cardHex,
      mutedHex: theme.mutedHex,
      textHex: theme.textHex,
      fontFamily: theme.fontFamily ?? "inter",
      uiStyle: theme.uiStyle ?? "vega",
      glassLevel: theme.glassLevel ?? glassLevelFromParams(theme.glass),
      island: theme.island ?? DEFAULT_ISLAND_PREFERENCES,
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
  "obsidian_glass",
  "tokyo_night",
  "catppuccin_mocha",
  "catppuccin_latte",
  "nord",
  "rose_pine",
  "gruvbox",
  "pure_light",
  "clear_liquid",
  "aurora",
  "solar",
  "midnight",
  "custom",
];
const VALID_FONTS: FontFamilyId[] = FONT_OPTIONS.map((f) => f.id);
const VALID_STYLES: UiStyleId[] = UI_STYLE_OPTIONS.map((s) => s.id);
const VALID_ANCHORS: IslandAnchor[] = ISLAND_ANCHOR_OPTIONS.map((a) => a.id);

/** Validates and parses a JSON theme payload (accepts Studio camelCase & wire snake_case). */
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
    return {
      ok: false,
      error: `Invalid mode '${String(obj.mode)}' (expected light, dark, or system)`,
    };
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
    1.0,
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

  const fontRaw = typeof obj.fontFamily === "string" ? (obj.fontFamily as FontFamilyId) : "inter";
  const fontFamily: FontFamilyId = VALID_FONTS.includes(fontRaw) ? fontRaw : "inter";

  const styleRaw = typeof obj.uiStyle === "string" ? (obj.uiStyle as UiStyleId) : "vega";
  const uiStyle: UiStyleId = VALID_STYLES.includes(styleRaw) ? styleRaw : "vega";

  const islandObj =
    obj.island && typeof obj.island === "object"
      ? (obj.island as Record<string, unknown>)
      : {};
  const anchorRaw =
    typeof islandObj.anchor === "string" ? (islandObj.anchor as IslandAnchor) : "top-center";
  const island: IslandPreferences = {
    anchor: VALID_ANCHORS.includes(anchorRaw) ? anchorRaw : "top-center",
    autoHide: typeof islandObj.autoHide === "boolean" ? islandObj.autoHide : true,
    edgeHover: typeof islandObj.edgeHover === "boolean" ? islandObj.edgeHover : true,
  };

  const glass: GlassParams = {
    surfaceOpacity,
    blurRadiusPx,
    borderOpacity,
    glowIntensity,
  };

  return {
    ok: true,
    theme: {
      preset,
      label: typeof obj.label === "string" && obj.label.trim() ? obj.label.trim() : "Imported Theme",
      mode: modeRaw,
      accentHex,
      secondaryHex,
      surfaceHex,
      cardHex: typeof obj.cardHex === "string" && isValidHexColor(obj.cardHex) ? obj.cardHex : base.cardHex,
      mutedHex: typeof obj.mutedHex === "string" && isValidHexColor(obj.mutedHex) ? obj.mutedHex : base.mutedHex,
      textHex,
      fontFamily,
      uiStyle,
      glassLevel:
        typeof obj.glassLevel === "number" && Number.isFinite(obj.glassLevel)
          ? Math.max(0, Math.min(100, Math.round(obj.glassLevel)))
          : glassLevelFromParams(glass),
      island,
      glass,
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

function mixHex(hexA: string, hexB: string, weightB: number): string {
  const a = parseHexRgb(hexA);
  const b = parseHexRgb(hexB);
  if (!a || !b) return hexA;
  return rgbToHex(
    a[0] + (b[0] - a[0]) * weightB,
    a[1] + (b[1] - a[1]) * weightB,
    a[2] + (b[2] - a[2]) * weightB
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
 * meets WCAG AA (`>= 4.5:1`) against `surfaceHex` on both light and dark surfaces.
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

/**
 * Computes all CSS custom properties for BOTH shadcn/ui Base UI tokens (`--background`,
 * `--card`, `--primary`, `--radius`, `--font-sans`, etc.) AND Liquid Glass optical tokens.
 */
export function buildThemeCssVars(theme: ThemeSpec): CSSProperties {
  const isLight = resolveIsLight(theme);
  const accentHex = isValidHexColor(theme.accentHex) ? theme.accentHex.toUpperCase() : "#34D399";
  const secondaryHex = isValidHexColor(theme.secondaryHex)
    ? theme.secondaryHex.toUpperCase()
    : "#38BDF8";
  const surfaceHex = isValidHexColor(theme.surfaceHex)
    ? theme.surfaceHex.toUpperCase()
    : isLight
      ? "#F8FAFC"
      : "#0B0F17";
  const textHex = isValidHexColor(theme.textHex)
    ? theme.textHex.toUpperCase()
    : isLight
      ? "#0F172A"
      : "#F4F4F5";

  const cardHex =
    theme.cardHex && isValidHexColor(theme.cardHex)
      ? theme.cardHex.toUpperCase()
      : isLight
        ? "#FFFFFF"
        : mixHex(surfaceHex, "#FFFFFF", 0.06);
  const mutedHex =
    theme.mutedHex && isValidHexColor(theme.mutedHex)
      ? theme.mutedHex.toUpperCase()
      : isLight
        ? mixHex(surfaceHex, "#0F172A", 0.06)
        : mixHex(surfaceHex, "#FFFFFF", 0.11);
  const mutedFgHex = isLight ? mixHex(textHex, surfaceHex, 0.42) : mixHex(textHex, surfaceHex, 0.36);

  const primaryFgHex = contrastRatio("#090D14", accentHex) >= contrastRatio("#FFFFFF", accentHex)
    ? "#090D14"
    : "#FFFFFF";

  const accentRgb = hexToRgbTriplet(accentHex, "52, 211, 153");
  const secondaryRgb = hexToRgbTriplet(secondaryHex, "56, 189, 248");
  const surfaceRgb = hexToRgbTriplet(surfaceHex, isLight ? "248, 250, 252" : "11, 15, 23");
  const cardRgb = hexToRgbTriplet(cardHex, isLight ? "255, 255, 255" : "17, 24, 39");
  const borderRgb = isLight ? "15, 23, 42" : "255, 255, 255";
  const accentInk = computeAccessibleAccentInk(accentHex, surfaceHex, isLight);
  const secondaryInk = computeAccessibleAccentInk(secondaryHex, surfaceHex, isLight);

  const fontOpt = fontOptionById(theme.fontFamily);
  const styleOpt = uiStyleOptionById(theme.uiStyle);

  const glassLevel =
    typeof theme.glassLevel === "number" ? theme.glassLevel : glassLevelFromParams(theme.glass);
  const glassFactor = Math.max(0, Math.min(1, glassLevel / 100));

  // Card background smoothly shifts from solid shadcn card at 0% to frosted glass at 100%
  const cardBgAlpha = Number((1.0 - glassFactor * (isLight ? 0.36 : 0.46)).toFixed(3));
  const cardBgCss = glassFactor <= 0.02 ? cardHex : `rgba(${cardRgb}, ${cardBgAlpha})`;
  const popoverBgCss =
    glassFactor <= 0.02
      ? cardHex
      : `rgba(${cardRgb}, ${Math.min(0.98, cardBgAlpha + 0.14).toFixed(3)})`;
  const borderCss = `rgba(${borderRgb}, ${Math.max(0.1, theme.glass.borderOpacity * 0.72).toFixed(3)})`;
  const sidebarBgCss =
    glassFactor <= 0.02
      ? mixHex(surfaceHex, cardHex, 0.5)
      : `rgba(${surfaceRgb}, ${Math.min(0.95, theme.glass.surfaceOpacity + 0.14).toFixed(3)})`;

  return {
    // shadcn/ui Base UI semantic tokens
    "--background": surfaceHex,
    "--foreground": textHex,
    "--card": cardBgCss,
    "--card-foreground": textHex,
    "--popover": popoverBgCss,
    "--popover-foreground": textHex,
    "--primary": accentHex,
    "--primary-foreground": primaryFgHex,
    "--secondary": mutedHex,
    "--secondary-foreground": textHex,
    "--muted": mutedHex,
    "--muted-foreground": mutedFgHex,
    "--accent": `rgba(${accentRgb}, ${isLight ? "0.14" : "0.18"})`,
    "--accent-foreground": textHex,
    "--border": borderCss,
    "--input": borderCss,
    "--ring": accentHex,
    "--sidebar": sidebarBgCss,
    "--sidebar-foreground": textHex,
    "--sidebar-primary": accentHex,
    "--sidebar-primary-foreground": primaryFgHex,
    "--sidebar-accent": `rgba(${accentRgb}, ${isLight ? "0.14" : "0.18"})`,
    "--sidebar-accent-foreground": textHex,
    "--sidebar-border": borderCss,
    "--sidebar-ring": accentHex,
    "--radius": styleOpt.radiusCss,
    "--font-sans": fontOpt.cssFamily,
    "--font-heading": fontOpt.cssFamily,

    // Liquid Glass optical tokens (Studio + Dynamic Island)
    "--lg-accent": accentHex,
    "--lg-accent-ink": accentInk,
    "--lg-accent-rgb": accentRgb,
    "--lg-secondary": secondaryHex,
    "--lg-secondary-ink": secondaryInk,
    "--lg-secondary-rgb": secondaryRgb,
    "--lg-surface-rgb": surfaceRgb,
    "--lg-card-rgb": cardRgb,
    "--lg-text": textHex,
    "--lg-border-rgb": borderRgb,
    "--lg-surface-opacity": String(theme.glass.surfaceOpacity),
    "--lg-blur": `${theme.glass.blurRadiusPx}px`,
    "--lg-border-opacity": String(theme.glass.borderOpacity),
    "--lg-glow-intensity": String(theme.glass.glowIntensity),
    "--lg-glass-factor": String(glassFactor.toFixed(3)),
    "--lg-specular-opacity":
      glassFactor <= 0.02 ? "0" : String((glassFactor * (isLight ? 0.65 : 0.18)).toFixed(3)),
    "--lg-shadow-opacity": isLight ? "0.12" : "0.48",
  } as CSSProperties;
}

/** Applies active theme vars, font, dark class, and UI style attribute to `document.documentElement`. */
export function applyThemeToDocument(theme: ThemeSpec): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const isLight = resolveIsLight(theme);
  root.classList.toggle("dark", !isLight);
  root.style.colorScheme = isLight ? "light" : "dark";
  root.setAttribute("data-ui-style", theme.uiStyle ?? "vega");
  root.setAttribute("data-theme-preset", theme.preset);
  const vars = buildThemeCssVars(theme) as Record<string, string>;
  for (const [key, value] of Object.entries(vars)) {
    root.style.setProperty(key, value);
  }
}
