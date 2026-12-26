import { useMemo, useState } from "react";
import { Layers, LayoutDashboard, ShieldCheck } from "lucide-react";
import { FloatingIslandPreview } from "./components/FloatingIslandPreview";
import { StudioConsole } from "./components/StudioConsole";
import { buildThemeCssVars, presetById, resolveIsLight } from "./theme";
import type { ExecutionSurface, OperatingMode, StudioTab, ThemeSpec } from "./types";

export function App() {
  const [viewMode, setViewMode] = useState<"studio" | "island">("studio");
  const [activeTab, setActiveTab] = useState<StudioTab>("overview");
  const [mode, setMode] = useState<OperatingMode>("confirm_risky");
  const [surface, setSurface] = useState<ExecutionSurface>("foreground_primary");
  const [voiceListening, setVoiceListening] = useState(true);
  const [theme, setTheme] = useState<ThemeSpec>(() => presetById("obsidian_glass"));

  const isLight = resolveIsLight(theme);
  const themeVars = useMemo(() => buildThemeCssVars(theme), [theme]);

  const backdropGradient = isLight
    ? `radial-gradient(circle at 18% 12%, rgba(var(--lg-accent-rgb), 0.22), transparent 44%), radial-gradient(circle at 84% 80%, rgba(var(--lg-accent-rgb), 0.14), transparent 48%), linear-gradient(160deg, #f1f5f9 0%, #e2e8f0 100%)`
    : `radial-gradient(circle at 18% 10%, rgba(var(--lg-accent-rgb), 0.20), transparent 42%), radial-gradient(circle at 82% 86%, rgba(var(--lg-accent-rgb), 0.12), transparent 46%), linear-gradient(165deg, #05070d 0%, #0b101b 100%)`;

  return (
    <div
      style={{ ...themeVars, backgroundImage: backdropGradient }}
      className={`min-h-screen transition-colors duration-300 ${
        isLight ? "text-slate-900" : "text-zinc-100"
      }`}
    >
      <header className="sticky top-0 z-20 px-4 pt-4 sm:px-6">
        <div className="lg-glass mx-auto flex max-w-6xl items-center justify-between rounded-2xl px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div
              className="flex h-9 w-9 items-center justify-center rounded-xl"
              style={{
                backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                boxShadow: "inset 0 0 0 1px rgba(var(--lg-accent-rgb), 0.35)",
              }}
            >
              <ShieldCheck className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight">Symbiosis Studio</h1>
              <p className={`text-xs ${isLight ? "text-slate-600" : "text-zinc-400"}`}>
                Liquid Glass · {theme.label} · Foreground Voice-First
              </p>
            </div>
          </div>

          <div
            className={`flex items-center gap-1 rounded-full p-1 ${
              isLight ? "bg-slate-900/5" : "bg-white/5"
            }`}
          >
            <button
              type="button"
              onClick={() => setViewMode("studio")}
              className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition"
              style={
                viewMode === "studio"
                  ? {
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                      color: "var(--lg-accent)",
                    }
                  : undefined
              }
            >
              <LayoutDashboard className="h-3.5 w-3.5" />
              Replay &amp; Workflows Studio
            </button>
            <button
              type="button"
              onClick={() => setViewMode("island")}
              className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition"
              style={
                viewMode === "island"
                  ? {
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                      color: "var(--lg-accent)",
                    }
                  : undefined
              }
            >
              <Layers className="h-3.5 w-3.5" />
              Dynamic Island
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6">
        {viewMode === "studio" ? (
          <StudioConsole
            activeTab={activeTab}
            onSelectTab={setActiveTab}
            mode={mode}
            onModeChange={setMode}
            surface={surface}
            onSurfaceChange={setSurface}
            voiceListening={voiceListening}
            onToggleVoice={() => setVoiceListening((v) => !v)}
            theme={theme}
            onThemeChange={setTheme}
            isLight={isLight}
          />
        ) : (
          <FloatingIslandPreview
            mode={mode}
            onModeChange={setMode}
            voiceListening={voiceListening}
            onToggleVoice={() => setVoiceListening((v) => !v)}
            surface={surface}
            isLight={isLight}
          />
        )}
      </main>
    </div>
  );
}
