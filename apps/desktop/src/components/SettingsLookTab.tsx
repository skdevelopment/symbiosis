import { useState } from "react";
import {
  Check,
  Copy,
  Moon,
  PictureInPicture2,
  Sparkles,
  Sun,
  Upload,
} from "lucide-react";
import {
  Accordion,
  AccordionContent,
  AccordionItem,
  AccordionTrigger,
} from "@/components/ui/accordion";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import {
  ACCENT_SWATCHES,
  DEFAULT_ISLAND_PREFERENCES,
  FONT_OPTIONS,
  ISLAND_ANCHOR_OPTIONS,
  THEME_PRESETS,
  UI_STYLE_OPTIONS,
  exportThemeJson,
  glassLevelFromParams,
  glassParamsFromLevel,
  importThemeJson,
  isValidHexColor,
  resolveIsLight,
} from "../theme";
import type {
  FontFamilyId,
  IslandAnchor,
  IslandPreferences,
  ThemeMode,
  ThemeSpec,
  UiStyleId,
} from "../types";

export interface SettingsLookTabProps {
  theme: ThemeSpec;
  onThemeChange: (next: ThemeSpec) => void;
  onIslandPreferencesChange: (prefs: IslandPreferences) => void;
  nativeIslandVisible: boolean;
  onToggleIsland: () => void;
}

export function SettingsLookTab({
  theme,
  onThemeChange,
  onIslandPreferencesChange,
  nativeIslandVisible,
  onToggleIsland,
}: SettingsLookTabProps) {
  const [customHex, setCustomHex] = useState(theme.accentHex);
  const [importText, setImportText] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const [copiedJson, setCopiedJson] = useState(false);

  const isLight = resolveIsLight(theme);
  const glassLevel =
    typeof theme.glassLevel === "number" ? theme.glassLevel : glassLevelFromParams(theme.glass);
  const islandPrefs = theme.island ?? DEFAULT_ISLAND_PREFERENCES;

  const selectPreset = (preset: ThemeSpec) => {
    const nextLight = resolveIsLight(preset);
    const level = preset.glassLevel ?? 50;
    const next: ThemeSpec = {
      ...preset,
      fontFamily: theme.fontFamily ?? preset.fontFamily ?? "inter",
      uiStyle: theme.uiStyle ?? preset.uiStyle ?? "vega",
      glassLevel: level,
      glass: glassParamsFromLevel(level, nextLight),
      island: { ...islandPrefs },
    };
    setCustomHex(next.accentHex);
    onThemeChange(next);
  };

  const setDarkLight = (mode: ThemeMode) => {
    const nextIsLight = mode === "light";
    // If current preset matches polarity, keep its palette; otherwise pair dark/light cleanly.
    const nextSurface = nextIsLight
      ? theme.preset === "catppuccin_mocha" || theme.preset === "catppuccin_latte"
        ? "#EFF1F5"
        : "#F8FAFC"
      : theme.preset === "catppuccin_latte" || theme.preset === "catppuccin_mocha"
        ? "#1E1E2E"
        : "#0B0F17";
    const nextCard = nextIsLight ? "#FFFFFF" : "#111827";
    const nextMuted = nextIsLight ? "#F1F5F9" : "#1E293B";
    const nextText = nextIsLight ? "#0F172A" : "#F4F4F5";
    onThemeChange({
      ...theme,
      mode,
      surfaceHex: nextSurface,
      cardHex: nextCard,
      mutedHex: nextMuted,
      textHex: nextText,
      glass: glassParamsFromLevel(glassLevel, nextIsLight),
    });
  };

  const applyAccent = (hex: string, secondaryHex?: string) => {
    const clean = hex.trim().toUpperCase();
    setCustomHex(clean);
    if (!isValidHexColor(clean)) return;
    onThemeChange({
      ...theme,
      accentHex: clean,
      secondaryHex: secondaryHex ?? theme.secondaryHex,
    });
  };

  const applyGlassLevel = (level: number) => {
    const clamped = Math.max(0, Math.min(100, Math.round(level)));
    onThemeChange({
      ...theme,
      glassLevel: clamped,
      glass: glassParamsFromLevel(clamped, isLight),
    });
  };

  const updateIsland = (patch: Partial<IslandPreferences>) => {
    const nextIsland: IslandPreferences = {
      ...islandPrefs,
      ...patch,
    };
    onThemeChange({
      ...theme,
      island: nextIsland,
    });
    onIslandPreferencesChange(nextIsland);
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Theme Presets & Polarity */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Theme Presets</CardTitle>
              <CardDescription>
                Pick a preloaded theme or switch between Dark and Light anytime.
              </CardDescription>
            </div>
            <ToggleGroup
              multiple={false}
              variant="outline"
              size="sm"
              spacing={0}
              value={[isLight ? "light" : "dark"]}
              onValueChange={(vals) => {
                const next = vals[0] as ThemeMode | undefined;
                if (next) setDarkLight(next);
              }}
            >
              <ToggleGroupItem value="dark" className="gap-1.5 text-xs">
                <Moon className="h-3.5 w-3.5" />
                Dark
              </ToggleGroupItem>
              <ToggleGroupItem value="light" className="gap-1.5 text-xs">
                <Sun className="h-3.5 w-3.5" />
                Light
              </ToggleGroupItem>
            </ToggleGroup>
          </div>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {THEME_PRESETS.map((preset) => {
              const active = theme.preset === preset.preset;
              return (
                <button
                  key={preset.preset}
                  type="button"
                  onClick={() => selectPreset(preset)}
                  className={`group flex flex-col gap-2 rounded-lg border p-2.5 text-left transition cursor-pointer ${
                    active
                      ? "border-primary ring-2 ring-primary/30"
                      : "border-border/70 hover:border-foreground/30"
                  }`}
                >
                  {/* Visual palette preview bar */}
                  <div
                    className="flex h-10 w-full items-end justify-between rounded-md border border-white/10 p-1.5"
                    style={{ backgroundColor: preset.surfaceHex }}
                  >
                    <div className="flex items-center gap-1">
                      <span
                        className="h-3.5 w-3.5 rounded-full border border-white/20"
                        style={{ backgroundColor: preset.accentHex }}
                      />
                      <span
                        className="h-3 w-3 rounded-full border border-white/20"
                        style={{ backgroundColor: preset.secondaryHex }}
                      />
                    </div>
                    {active && (
                      <span
                        className="flex h-4 w-4 items-center justify-center rounded-full"
                        style={{ backgroundColor: preset.accentHex, color: "#090D14" }}
                      >
                        <Check className="h-2.5 w-2.5" />
                      </span>
                    )}
                  </div>
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-xs font-medium truncate">{preset.label}</span>
                    <Badge variant="outline" className="text-[9px] px-1.5 h-4">
                      {preset.mode === "light" ? "Light" : "Dark"}
                    </Badge>
                  </div>
                </button>
              );
            })}
          </div>

          <Separator className="my-2" />

          {/* Accent Color Swatches + Custom Hex */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium">Accent Color</span>
              <div className="flex flex-wrap items-center gap-1.5">
                {ACCENT_SWATCHES.map((sw) => {
                  const selected = theme.accentHex.toUpperCase() === sw.hex.toUpperCase();
                  return (
                    <button
                      key={sw.hex}
                      type="button"
                      title={sw.label}
                      aria-label={`Accent ${sw.label}`}
                      onClick={() => applyAccent(sw.hex, sw.secondaryHex)}
                      className={`flex h-6 w-6 items-center justify-center rounded-full border transition cursor-pointer ${
                        selected ? "scale-110 ring-2 ring-foreground/60" : "border-white/20"
                      }`}
                      style={{ backgroundColor: sw.hex }}
                    >
                      {selected && <Check className="h-3 w-3 text-slate-950" />}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground">Custom Hex</span>
              <Input
                value={customHex}
                onChange={(e) => applyAccent(e.target.value)}
                placeholder="#34D399"
                className="w-28 h-8 font-mono text-xs"
              />
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Typography, UI Style & Liquid Glass Level */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle>Style, Font &amp; Liquid Glass</CardTitle>
          <CardDescription>
            Applied live across Small Mode, Large Mode, and the Dynamic Island.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-5">
          {/* Font Family Picker */}
          <div className="flex flex-col gap-2">
            <span className="text-xs font-medium">Font Family</span>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {FONT_OPTIONS.map((font) => {
                const active = (theme.fontFamily ?? "inter") === font.id;
                return (
                  <button
                    key={font.id}
                    type="button"
                    onClick={() =>
                      onThemeChange({
                        ...theme,
                        fontFamily: font.id as FontFamilyId,
                      })
                    }
                    style={{ fontFamily: font.cssFamily }}
                    className={`flex flex-col gap-0.5 rounded-lg border px-3 py-2 text-left transition cursor-pointer ${
                      active
                        ? "border-primary bg-accent/60"
                        : "border-border/70 hover:border-foreground/30"
                    }`}
                  >
                    <span className="text-xs font-semibold">{font.label}</span>
                    <span className="text-[11px] text-muted-foreground">{font.sample}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <Separator />

          {/* shadcn Base UI Style: Vega (default) / Maia / Nova */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Interface Style</div>
              <div className="text-[11px] text-muted-foreground">
                Vega is crisp classic shadcn, Maia is softer/rounded, Nova is compact.
              </div>
            </div>
            <ToggleGroup
              multiple={false}
              variant="outline"
              size="sm"
              spacing={0}
              value={[theme.uiStyle ?? "vega"]}
              onValueChange={(vals) => {
                const next = vals[0] as UiStyleId | undefined;
                if (next) onThemeChange({ ...theme, uiStyle: next });
              }}
            >
              {UI_STYLE_OPTIONS.map((st) => (
                <ToggleGroupItem key={st.id} value={st.id} className="text-xs px-3">
                  {st.label}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          </div>

          <Separator />

          {/* Liquid Glass Level Slider (0% Solid shadcn -> 100% Crystal Frosted Glass) */}
          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="text-xs font-medium">Liquid Glass Level</div>
                <div className="text-[11px] text-muted-foreground">
                  {glassLevel <= 5
                    ? "Solid shadcn surfaces (no blur)"
                    : glassLevel >= 75
                      ? "Crystal frosted glass with specular sheen"
                      : "Balanced translucent glass"}
                </div>
              </div>
              <Badge variant="secondary" className="font-mono text-xs">
                {glassLevel}%
              </Badge>
            </div>
            <Slider
              value={[glassLevel]}
              min={0}
              max={100}
              step={1}
              onValueChange={(val) => {
                const next = Array.isArray(val) ? val[0] : val;
                if (typeof next === "number") applyGlassLevel(next);
              }}
              aria-label="Liquid Glass Level"
            />
            <div className="flex justify-between text-[10px] text-muted-foreground">
              <span>0% Solid shadcn</span>
              <span>50% Frosted</span>
              <span>100% Crystal Glass</span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Dynamic Island Settings */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Dynamic Island</CardTitle>
              <CardDescription>
                True borderless liquid-drop pill that tucks cleanly into your screen edge.
              </CardDescription>
            </div>
            <Button
              type="button"
              size="sm"
              variant={nativeIslandVisible ? "secondary" : "default"}
              onClick={onToggleIsland}
              className="gap-1.5"
            >
              <PictureInPicture2 className="h-3.5 w-3.5" />
              {nativeIslandVisible ? "Hide Island" : "Pop Out Island"}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="gap-4">
          <div className="flex flex-col gap-2">
            <span className="text-xs font-medium">Screen Edge Anchor</span>
            <ToggleGroup
              multiple={false}
              variant="outline"
              size="sm"
              spacing={0}
              value={[islandPrefs.anchor]}
              onValueChange={(vals) => {
                const anchor = vals[0] as IslandAnchor | undefined;
                if (anchor) updateIsland({ anchor });
              }}
              className="grid w-full grid-cols-2 sm:grid-cols-4"
            >
              {ISLAND_ANCHOR_OPTIONS.map((opt) => (
                <ToggleGroupItem key={opt.id} value={opt.id} className="text-xs">
                  {opt.label}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          </div>

          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Auto-Hide When Idle</div>
              <div className="text-[11px] text-muted-foreground">
                Smoothly retracts into the monitor edge when you aren&apos;t using it.
              </div>
            </div>
            <Switch
              checked={islandPrefs.autoHide}
              onCheckedChange={(checked) => updateIsland({ autoHide: checked })}
              aria-label="Auto-Hide When Idle"
            />
          </div>

          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Reveal on Screen-Edge Hover</div>
              <div className="text-[11px] text-muted-foreground">
                Move your mouse to the anchored screen edge to pull the island back out.
              </div>
            </div>
            <Switch
              checked={islandPrefs.edgeHover}
              onCheckedChange={(checked) => updateIsland({ edgeHover: checked })}
              aria-label="Reveal on Screen-Edge Hover"
            />
          </div>
        </CardContent>
      </Card>

      {/* Collapsible Import / Export Theme JSON */}
      <Accordion>
        <AccordionItem value="theme-json" className="rounded-lg border border-border/70 px-3">
          <AccordionTrigger className="py-2.5 text-xs text-muted-foreground hover:no-underline">
            <span className="flex items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5" />
              Import / Export Theme JSON
            </span>
          </AccordionTrigger>
          <AccordionContent>
            <div className="flex flex-col gap-3 pt-1">
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  className="gap-1.5"
                  onClick={() => {
                    void navigator.clipboard?.writeText(exportThemeJson(theme));
                    setCopiedJson(true);
                    window.setTimeout(() => setCopiedJson(false), 1800);
                  }}
                >
                  {copiedJson ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  {copiedJson ? "Copied Theme JSON" : "Copy Current Theme JSON"}
                </Button>
              </div>
              <div className="flex gap-2">
                <Input
                  value={importText}
                  onChange={(e) => {
                    setImportText(e.target.value);
                    setImportError(null);
                  }}
                  placeholder="Paste theme JSON here…"
                  className="font-mono text-xs h-8"
                />
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={!importText.trim()}
                  onClick={() => {
                    const parsed = importThemeJson(importText);
                    if (!parsed.ok) {
                      setImportError(parsed.error);
                    } else {
                      setImportError(null);
                      setImportText("");
                      setCustomHex(parsed.theme.accentHex);
                      onThemeChange(parsed.theme);
                    }
                  }}
                  className="gap-1"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Import
                </Button>
              </div>
              {importError && <p className="text-xs text-destructive">{importError}</p>}
            </div>
          </AccordionContent>
        </AccordionItem>
      </Accordion>
    </div>
  );
}
