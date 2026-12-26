use serde::{Deserialize, Serialize};

/// Appearance polarity synchronized between the Tauri v2 Studio and native Liquid Glass HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Light,
    Dark,
    System,
}

/// Curated Liquid Glass presets shared across the Studio and native GPU overlays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreset {
    ClearLiquid,
    ObsidianGlass,
    Aurora,
    Solar,
    Midnight,
    Custom,
}

/// Optical parameters governing Liquid Glass translucency, blur, border hairlines, and glow.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GlassParams {
    /// Background glass fill opacity in `[0.05, 1.0]`.
    pub surface_opacity: f32,
    /// Backdrop blur radius in logical pixels (`0..=64`).
    pub blur_radius_px: u8,
    /// Crisp hairline border opacity in `[0.0, 1.0]`.
    pub border_opacity: f32,
    /// Subtle ambient accent glow intensity in `[0.0, 1.0]`.
    pub glow_intensity: f32,
}

impl GlassParams {
    pub fn is_valid(&self) -> bool {
        self.surface_opacity.is_finite()
            && (0.05..=1.0).contains(&self.surface_opacity)
            && self.blur_radius_px <= 64
            && self.border_opacity.is_finite()
            && (0.0..=1.0).contains(&self.border_opacity)
            && self.glow_intensity.is_finite()
            && (0.0..=1.0).contains(&self.glow_intensity)
    }
}

/// Shared Theme Engine specification driving both `apps/desktop` and `symbiosis-overlay`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeSpec {
    pub preset: ThemePreset,
    pub mode: ThemeMode,
    pub accent_hex: String,
    pub surface_hex: String,
    pub text_hex: String,
    pub glass: GlassParams,
}

impl Default for ThemeSpec {
    fn default() -> Self {
        Self::from_preset(ThemePreset::ObsidianGlass)
    }
}

impl ThemeSpec {
    /// Returns the curated [`ThemeSpec`] for a built-in Liquid Glass preset.
    pub fn from_preset(preset: ThemePreset) -> Self {
        match preset {
            ThemePreset::ClearLiquid => Self {
                preset,
                mode: ThemeMode::Light,
                accent_hex: "#0EA5E9".to_owned(),
                surface_hex: "#F8FAFC".to_owned(),
                text_hex: "#0F172A".to_owned(),
                glass: GlassParams {
                    surface_opacity: 0.62,
                    blur_radius_px: 28,
                    border_opacity: 0.45,
                    glow_intensity: 0.28,
                },
            },
            ThemePreset::ObsidianGlass | ThemePreset::Custom => Self {
                preset,
                mode: ThemeMode::Dark,
                accent_hex: "#34D399".to_owned(),
                surface_hex: "#0B0F17".to_owned(),
                text_hex: "#F4F4F5".to_owned(),
                glass: GlassParams {
                    surface_opacity: 0.56,
                    blur_radius_px: 26,
                    border_opacity: 0.24,
                    glow_intensity: 0.35,
                },
            },
            ThemePreset::Aurora => Self {
                preset,
                mode: ThemeMode::Dark,
                accent_hex: "#2DD4BF".to_owned(),
                surface_hex: "#08141E".to_owned(),
                text_hex: "#ECFEFF".to_owned(),
                glass: GlassParams {
                    surface_opacity: 0.52,
                    blur_radius_px: 30,
                    border_opacity: 0.28,
                    glow_intensity: 0.48,
                },
            },
            ThemePreset::Solar => Self {
                preset,
                mode: ThemeMode::Light,
                accent_hex: "#F59E0B".to_owned(),
                surface_hex: "#FFFBEB".to_owned(),
                text_hex: "#1C1917".to_owned(),
                glass: GlassParams {
                    surface_opacity: 0.68,
                    blur_radius_px: 22,
                    border_opacity: 0.38,
                    glow_intensity: 0.32,
                },
            },
            ThemePreset::Midnight => Self {
                preset,
                mode: ThemeMode::Dark,
                accent_hex: "#818CF8".to_owned(),
                surface_hex: "#090B1A".to_owned(),
                text_hex: "#EEF2FF".to_owned(),
                glass: GlassParams {
                    surface_opacity: 0.60,
                    blur_radius_px: 28,
                    border_opacity: 0.26,
                    glow_intensity: 0.42,
                },
            },
        }
    }

    /// Returns all five curated Liquid Glass presets.
    pub fn builtin_presets() -> Vec<Self> {
        [
            ThemePreset::ClearLiquid,
            ThemePreset::ObsidianGlass,
            ThemePreset::Aurora,
            ThemePreset::Solar,
            ThemePreset::Midnight,
        ]
        .into_iter()
        .map(Self::from_preset)
        .collect()
    }

    /// Validates hex colors (`#RRGGBB`) and glass optical ranges.
    pub fn is_valid(&self) -> bool {
        is_hex_rgb(&self.accent_hex)
            && is_hex_rgb(&self.surface_hex)
            && is_hex_rgb(&self.text_hex)
            && self.glass.is_valid()
    }
}

fn is_hex_rgb(value: &str) -> bool {
    let Some(hex) = value.strip_prefix('#') else {
        return false;
    };
    hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}
