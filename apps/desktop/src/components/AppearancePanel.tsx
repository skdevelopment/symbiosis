import { Palette, Sun, Moon, Monitor, Sparkles, CheckCircle2 } from "lucide-react";
import { LIQUID_GLASS_PRESETS } from "../theme";
import type { ExecutionSurface, OperatingMode, ThemeMode, ThemeSpec } from "../types";
import { FloatingIslandPreview } from "./FloatingIslandPreview";

interface AppearancePanelProps {
  theme: ThemeSpec;
  onThemeChange: (next: ThemeSpec) => void;
  themeSyncedLive: boolean;
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  surface: ExecutionSurface;
  waveformBars: number[];
  statusText: string;
  onEmergencyStop: () => void;
  isLight: boolean;
}

const MODE_OPTIONS: { id: ThemeMode; label: string; icon: typeof Sun }[] = [
  { id: "light", label: "Light", icon: Sun },
  { id: "dark", label: "Dark", icon: Moon },
  { id: "system", label: "System", icon: Monitor },
];

export function AppearancePanel({
  theme,
  onThemeChange,
  themeSyncedLive,
  mode,
  onModeChange,
  voiceListening,
  onToggleVoice,
  surface,
  waveformBars,
  statusText,
  onEmergencyStop,
  isLight,
}: AppearancePanelProps) {
  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const panelBg = isLight ? "bg-slate-900/[0.04]" : "bg-white/[0.03]";

  const updateCustom = (patch: Partial<ThemeSpec>) => {
    onThemeChange({
      ...theme,
      ...patch,
      preset: "custom",
      label: "Custom Liquid",
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Palette className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
            Liquid Glass Theme Studio
          </h2>
          <p className={`text-sm ${muted}`}>
            Shared <code className="font-mono text-xs">ThemeSpec</code> synchronized in real time
            across Studio and the native <code>tiny-skia</code> Dynamic Island HUD via{" "}
            <code className="font-mono text-xs">PUT /v1/theme</code>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className="flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
              color: "var(--lg-accent)",
            }}
          >
            <CheckCircle2 className="h-3 w-3" />
            {themeSyncedLive ? "Synced to Broker" : "Saved Locally"}
          </span>

          {/* Light / Dark / System Toggle */}
          <div className={`flex items-center gap-1 rounded-full p-1 ${panelBg}`}>
            {MODE_OPTIONS.map(({ id, label, icon: Icon }) => {
              const active = theme.mode === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => updateCustom({ mode: id })}
                  className="flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium transition"
                  style={
                    active
                      ? {
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                          color: "var(--lg-accent)",
                        }
                      : undefined
                  }
                >
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Curated Liquid Glass Presets */}
      <div className="space-y-2.5">
        <div className="text-xs font-semibold uppercase tracking-wider opacity-70">
          Curated Liquid Glass Presets
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {LIQUID_GLASS_PRESETS.map((preset) => {
            const active = theme.preset === preset.preset;
            return (
              <button
                key={preset.preset}
                type="button"
                onClick={() => onThemeChange(preset)}
                className="lg-glass flex flex-col items-start gap-2.5 rounded-xl p-3 text-left transition hover:scale-[1.01]"
                style={
                  active
                    ? {
                        borderColor: preset.accentHex,
                        boxShadow: `0 0 0 1px ${preset.accentHex}`,
                      }
                    : undefined
                }
              >
                <div className="flex items-center gap-1.5">
                  <span
                    className="h-4 w-4 rounded-full ring-1 ring-white/30"
                    style={{ backgroundColor: preset.accentHex }}
                  />
                  <span
                    className="h-4 w-4 rounded-full ring-1 ring-white/20"
                    style={{ backgroundColor: preset.surfaceHex }}
                  />
                </div>
                <div>
                  <div className="text-xs font-semibold">{preset.label}</div>
                  <div className={`text-[10px] capitalize ${muted}`}>{preset.mode}</div>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Custom Colors & Glass Optical Sliders */}
      <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
        <div className={`rounded-xl p-4 space-y-4 ${panelBg}`}>
          <div className="text-xs font-semibold uppercase tracking-wider opacity-70">
            Custom Colors
          </div>

          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1.5 text-xs">
              <span className={muted}>Accent Color</span>
              <div className="flex items-center gap-2 rounded-lg border border-current/10 px-2.5 py-1.5">
                <input
                  type="color"
                  value={theme.accentHex}
                  onChange={(e) => updateCustom({ accentHex: e.target.value.toUpperCase() })}
                  className="h-5 w-6 cursor-pointer rounded bg-transparent"
                />
                <span className="font-mono text-xs">{theme.accentHex}</span>
              </div>
            </label>

            <label className="flex flex-col gap-1.5 text-xs">
              <span className={muted}>Glass Surface Tint</span>
              <div className="flex items-center gap-2 rounded-lg border border-current/10 px-2.5 py-1.5">
                <input
                  type="color"
                  value={theme.surfaceHex}
                  onChange={(e) => updateCustom({ surfaceHex: e.target.value.toUpperCase() })}
                  className="h-5 w-6 cursor-pointer rounded bg-transparent"
                />
                <span className="font-mono text-xs">{theme.surfaceHex}</span>
              </div>
            </label>
          </div>
        </div>

        <div className={`rounded-xl p-4 space-y-3.5 ${panelBg}`}>
          <div className="text-xs font-semibold uppercase tracking-wider opacity-70">
            Liquid Glass Optics
          </div>

          <SliderRow
            label="Surface Opacity"
            valueText={`${Math.round(theme.glass.surfaceOpacity * 100)}%`}
            min={15}
            max={92}
            value={Math.round(theme.glass.surfaceOpacity * 100)}
            onChange={(val) =>
              updateCustom({
                glass: { ...theme.glass, surfaceOpacity: val / 100 },
              })
            }
          />
          <SliderRow
            label="Backdrop Blur"
            valueText={`${theme.glass.blurRadiusPx} px`}
            min={0}
            max={48}
            value={theme.glass.blurRadiusPx}
            onChange={(val) =>
              updateCustom({
                glass: { ...theme.glass, blurRadiusPx: val },
              })
            }
          />
          <SliderRow
            label="Hairline Border Opacity"
            valueText={`${Math.round(theme.glass.borderOpacity * 100)}%`}
            min={8}
            max={80}
            value={Math.round(theme.glass.borderOpacity * 100)}
            onChange={(val) =>
              updateCustom({
                glass: { ...theme.glass, borderOpacity: val / 100 },
              })
            }
          />
          <SliderRow
            label="Border & Ambient Glow"
            valueText={`${Math.round(theme.glass.glowIntensity * 100)}%`}
            min={0}
            max={85}
            value={Math.round(theme.glass.glowIntensity * 100)}
            onChange={(val) =>
              updateCustom({
                glass: { ...theme.glass, glowIntensity: val / 100 },
              })
            }
          />
        </div>
      </div>

      {/* Live Inline Preview */}
      <div className="rounded-2xl border border-current/10 p-4 space-y-2">
        <div className="flex items-center justify-between text-xs">
          <span className="font-semibold flex items-center gap-1.5">
            <Sparkles className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
            Live Dynamic Island &amp; HUD Preview
          </span>
          <span className={`font-mono text-[11px] ${muted}`}>
            preset={theme.preset} · blur={theme.glass.blurRadiusPx}px
          </span>
        </div>
        <FloatingIslandPreview
          mode={mode}
          onModeChange={onModeChange}
          voiceListening={voiceListening}
          onToggleVoice={onToggleVoice}
          surface={surface}
          waveformBars={waveformBars}
          statusText={statusText}
          onEmergencyStop={onEmergencyStop}
          compact
          isLight={isLight}
        />
      </div>
    </div>
  );
}

function SliderRow({
  label,
  valueText,
  min,
  max,
  value,
  onChange,
}: {
  label: string;
  valueText: string;
  min: number;
  max: number;
  value: number;
  onChange: (val: number) => void;
}) {
  return (
    <label className="block space-y-1 text-xs">
      <div className="flex items-center justify-between">
        <span className="opacity-80">{label}</span>
        <span className="font-mono text-[11px] opacity-75">{valueText}</span>
      </div>
      <input
        type="range"
        min={min}
        max={max}
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
        className="w-full accent-[var(--lg-accent)]"
      />
    </label>
  );
}
