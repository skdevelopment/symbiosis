import { useEffect, useRef, useState } from "react";
import {
  Palette,
  Sun,
  Moon,
  Monitor,
  Sparkles,
  CheckCircle2,
  Copy,
  Download,
  Upload,
  AlertCircle,
} from "lucide-react";
import { LIQUID_GLASS_PRESETS, exportThemeJson, importThemeJson } from "../theme";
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
  const [showJsonTools, setShowJsonTools] = useState(false);
  const [importDraft, setImportDraft] = useState("");
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const noticeTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
      }
    };
  }, []);

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const panelBg = isLight ? "bg-slate-900/[0.04]" : "bg-white/[0.03]";
  const inputCls = isLight
    ? "bg-white/75 border-slate-900/15 text-slate-900"
    : "bg-black/30 border-white/15 text-zinc-100";

  const flash = (kind: "ok" | "err", text: string) => {
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    setNotice({ kind, text });
    noticeTimerRef.current = window.setTimeout(() => {
      noticeTimerRef.current = null;
      setNotice(null);
    }, 3200);
  };

  const updateCustom = (patch: Partial<ThemeSpec>) => {
    onThemeChange({
      ...theme,
      ...patch,
      preset: "custom",
      label: "Custom Liquid",
    });
  };

  const handleCopyJson = async () => {
    const json = exportThemeJson(theme);
    try {
      await navigator.clipboard.writeText(json);
      flash("ok", "Theme JSON copied to clipboard");
    } catch {
      setShowJsonTools(true);
      setImportDraft(json);
      flash("ok", "Theme JSON ready below to copy");
    }
  };

  const handleDownloadJson = () => {
    const json = exportThemeJson(theme);
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `symbiosis-theme-${theme.preset}.json`;
    link.click();
    URL.revokeObjectURL(url);
    flash("ok", `Exported symbiosis-theme-${theme.preset}.json`);
  };

  const handleApplyImport = () => {
    const parsed = importThemeJson(importDraft);
    if (!parsed.ok) {
      flash("err", parsed.error);
      return;
    }
    onThemeChange(parsed.theme);
    setShowJsonTools(false);
    setImportDraft("");
    flash("ok", `Imported theme "${parsed.theme.label}"`);
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === "string" ? reader.result : "";
      const parsed = importThemeJson(content);
      if (!parsed.ok) {
        flash("err", parsed.error);
        return;
      }
      onThemeChange(parsed.theme);
      flash("ok", `Imported "${parsed.theme.label}" from ${file.name}`);
    };
    reader.readAsText(file);
    e.target.value = "";
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Palette className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
            Liquid Glass Theme Studio
          </h2>
          <p className={`text-sm ${muted}`}>
            Shared <code className="font-mono text-xs">ThemeSpec</code> synchronized in real time
            across Studio, Dynamic Island, and the native <code>tiny-skia</code> HUD via{" "}
            <code className="font-mono text-xs">PUT /v1/theme</code>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className="flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
              color: "var(--lg-accent-ink)",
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
                          color: "var(--lg-accent-ink)",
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

      {notice && (
        <div
          className={`flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs ${
            notice.kind === "ok"
              ? isLight
                ? "border-emerald-600/30 bg-emerald-500/15 text-emerald-800"
                : "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
              : isLight
                ? "border-rose-600/30 bg-rose-500/15 text-rose-800"
                : "border-rose-500/30 bg-rose-500/10 text-rose-400"
          }`}
        >
          {notice.kind === "ok" ? (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          ) : (
            <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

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
                    className="h-4 w-4 rounded-full ring-1 ring-white/25"
                    style={{ backgroundColor: preset.secondaryHex }}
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
            Custom Palette
          </div>

          <div className="grid grid-cols-2 gap-3">
            <ColorPickerTile
              label="Primary Accent"
              value={theme.accentHex}
              muted={muted}
              onChange={(hex) => updateCustom({ accentHex: hex })}
            />
            <ColorPickerTile
              label="Secondary Glow"
              value={theme.secondaryHex}
              muted={muted}
              onChange={(hex) => updateCustom({ secondaryHex: hex })}
            />
            <ColorPickerTile
              label="Glass Surface Tint"
              value={theme.surfaceHex}
              muted={muted}
              onChange={(hex) => updateCustom({ surfaceHex: hex })}
            />
            <ColorPickerTile
              label="Ink & Label Text"
              value={theme.textHex}
              muted={muted}
              onChange={(hex) => updateCustom({ textHex: hex })}
            />
          </div>

          {/* Export / Import JSON Sharing Bar */}
          <div className="pt-3 border-t border-current/10 space-y-2.5">
            <div className="text-xs font-semibold uppercase tracking-wider opacity-70">
              Share Theme JSON
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleCopyJson()}
                className="flex items-center gap-1.5 rounded-lg border border-current/15 px-3 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)]"
              >
                <Copy className="h-3.5 w-3.5" />
                Copy JSON
              </button>
              <button
                type="button"
                onClick={handleDownloadJson}
                className="flex items-center gap-1.5 rounded-lg border border-current/15 px-3 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)]"
              >
                <Download className="h-3.5 w-3.5" />
                Export .json
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowJsonTools((v) => !v);
                  if (!showJsonTools && !importDraft) {
                    setImportDraft(exportThemeJson(theme));
                  }
                }}
                className="flex items-center gap-1.5 rounded-lg border border-current/15 px-3 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)]"
                style={{ color: "var(--lg-accent-ink)" }}
              >
                <Upload className="h-3.5 w-3.5" />
                Import JSON
              </button>
              <label className="cursor-pointer rounded-lg border border-current/15 px-3 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)]">
                Load File
                <input
                  type="file"
                  accept=".json,application/json"
                  onChange={handleFileUpload}
                  className="hidden"
                />
              </label>
            </div>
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

      {/* Collapsible JSON Editor for Paste-to-Import */}
      {showJsonTools && (
        <div className={`rounded-2xl border border-current/15 p-4 space-y-3 ${panelBg}`}>
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold">Paste Symbiosis Theme JSON</span>
            <span className={muted}>Supports both Studio camelCase and broker wire snake_case</span>
          </div>
          <textarea
            rows={8}
            value={importDraft}
            onChange={(e) => setImportDraft(e.target.value)}
            className={`w-full rounded-xl border p-3 text-xs font-mono outline-none ${inputCls}`}
          />
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowJsonTools(false)}
              className="rounded-full border border-current/15 px-3.5 py-1.5 text-xs font-medium"
            >
              Close
            </button>
            <button
              type="button"
              onClick={handleApplyImport}
              className="rounded-full px-4 py-1.5 text-xs font-semibold"
              style={{ backgroundColor: "var(--lg-accent)", color: "#090D16" }}
            >
              Apply Theme JSON
            </button>
          </div>
        </div>
      )}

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

function ColorPickerTile({
  label,
  value,
  muted,
  onChange,
}: {
  label: string;
  value: string;
  muted: string;
  onChange: (hex: string) => void;
}) {
  return (
    <label className="flex flex-col gap-1.5 text-xs">
      <span className={muted}>{label}</span>
      <div className="flex items-center gap-2 rounded-lg border border-current/10 px-2.5 py-1.5">
        <input
          type="color"
          value={value}
          onChange={(e) => onChange(e.target.value.toUpperCase())}
          className="h-5 w-6 cursor-pointer rounded bg-transparent"
        />
        <span className="font-mono text-xs">{value}</span>
      </div>
    </label>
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
