export type StudioTab =
  | "overview"
  | "replay"
  | "workflows"
  | "providers"
  | "voice"
  | "safety"
  | "appearance"
  | "mcp";

export type OperatingMode =
  | "observe"
  | "assist"
  | "confirm_risky"
  | "preempted";

export type ExecutionSurface = "foreground_primary" | "background_best_effort";

export type ThemeMode = "light" | "dark" | "system";

export type ThemePresetId =
  | "clear_liquid"
  | "obsidian_glass"
  | "aurora"
  | "solar"
  | "midnight"
  | "custom";

export interface GlassParams {
  surfaceOpacity: number;
  blurRadiusPx: number;
  borderOpacity: number;
  glowIntensity: number;
}

export interface ThemeSpec {
  preset: ThemePresetId;
  label: string;
  mode: ThemeMode;
  accentHex: string;
  surfaceHex: string;
  textHex: string;
  glass: GlassParams;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  event: string;
  tier: "read_only" | "standard" | "consequential" | "hard_forbidden";
  outcome: string;
}

export interface ProviderItem {
  name: string;
  role: "Decider" | "Planner" | "Grounder" | "Speech";
  locality: "Local" | "Cloud" | "Hybrid";
  protocol: string;
  latencyTarget: string;
}

export interface ReplayFrame {
  epoch: number;
  timestamp: string;
  app: string;
  surface: ExecutionSurface;
  action: string;
  groundingTier: string;
  latencyMs: string;
  maskedPasswordBoxes: number;
  status: string;
}

export interface WorkflowItem {
  id: string;
  name: string;
  voiceTrigger: string;
  steps: number;
  surface: ExecutionSurface;
  maxRiskTier: "standard" | "consequential";
  scopeSummary: string;
}
