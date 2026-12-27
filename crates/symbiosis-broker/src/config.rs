//! Persistent user configuration (`config.toml`) with `0600` POSIX permissions, strict
//! `deny_unknown_fields` validation, and zero-plaintext-secret resolution via OS
//! [`SecretStore`] or environment variable references.

use std::path::PathBuf;

pub use symbiosis_api::{
    BrokerRuntimeState, CliBridgePreset, CliBridgeSettings, ConfigError, ConfigResponse,
    ConfigSecretStatus, DeciderConfig, DeciderKind, GrounderBackendKind, GrounderConfig,
    ProviderConfig, SymbiosisConfig, VoiceConfig, VoiceInputMode, VoiceMode,
    default_env_var_for_provider, default_excluded_apps, default_secret_key_for_provider,
    looks_like_plaintext_secret, parse_provider_preset,
};
use symbiosis_os::SecretStore;
use symbiosis_policy::SecretString;

use crate::bridge::default_config_dir;

/// Returns the default persistent user configuration path:
/// - Linux: `$XDG_CONFIG_HOME/symbiosis/config.toml` or `~/.config/symbiosis/config.toml`
/// - macOS: `~/Library/Application Support/symbiosis/config.toml` (or `$XDG_CONFIG_HOME` override)
/// - Windows: `%APPDATA%\symbiosis\config.toml` (or `%LOCALAPPDATA%` fallback)
pub fn default_config_path() -> PathBuf {
    default_config_dir().join("config.toml")
}

/// Resolves a secret from the OS encrypted [`SecretStore`] first (using `secret_store_key`),
/// then the broker's zeroizing session memory vault (if `runtime` is provided), and finally
/// the named environment variable (`api_key_env`).
///
/// Never reads raw secret values from `config.toml`.
pub async fn resolve_secret_reference_with_runtime(
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
    secret_store_key: Option<&str>,
    api_key_env: Option<&str>,
) -> Option<SecretString> {
    if let Some(key) = secret_store_key.map(str::trim).filter(|k| !k.is_empty()) {
        if let Some(store) = secret_store
            && let Ok(secret) = store.get_secret(key).await
            && !secret.trim().is_empty()
        {
            return Some(SecretString::new(secret.trim().to_owned()));
        }
        if let Some(rt) = runtime
            && let Some(vaulted) = rt.get_vaulted_secret(key)
            && !vaulted.expose().trim().is_empty()
        {
            return Some(SecretString::new(vaulted.expose().trim().to_owned()));
        }
    }

    if let Some(env_name) = api_key_env
        && !env_name.trim().is_empty()
        && let Ok(val) = std::env::var(env_name.trim())
        && !val.trim().is_empty()
    {
        return Some(SecretString::new(val.trim().to_owned()));
    }

    None
}

/// Resolves a secret from the OS encrypted [`SecretStore`] first (using `secret_store_key`),
/// falling back to the named environment variable (`api_key_env`).
///
/// Never reads raw secret values from `config.toml`.
pub async fn resolve_secret_reference(
    secret_store: Option<&dyn SecretStore>,
    secret_store_key: Option<&str>,
    api_key_env: Option<&str>,
) -> Option<SecretString> {
    resolve_secret_reference_with_runtime(None, secret_store, secret_store_key, api_key_env).await
}

/// Resolves the configured Planner provider secret using OS `SecretStore`, session vault, or env var reference.
pub async fn resolve_provider_secret_with_runtime(
    config: &SymbiosisConfig,
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Option<SecretString> {
    resolve_secret_reference_with_runtime(
        runtime,
        secret_store,
        config.provider.secret_store_key.as_deref(),
        config.provider.api_key_env.as_deref(),
    )
    .await
}

/// Resolves the configured Planner provider secret using OS `SecretStore` or env var reference.
pub async fn resolve_provider_secret(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Option<SecretString> {
    resolve_provider_secret_with_runtime(config, None, secret_store).await
}

/// Resolves the configured System-1 decider secret using OS `SecretStore`, session vault, or env var reference.
pub async fn resolve_decider_secret_with_runtime(
    config: &SymbiosisConfig,
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Option<SecretString> {
    resolve_secret_reference_with_runtime(
        runtime,
        secret_store,
        config.decider.secret_store_key.as_deref(),
        config.decider.api_key_env.as_deref(),
    )
    .await
}

/// Resolves the configured System-1 decider secret using OS `SecretStore` or env var reference.
pub async fn resolve_decider_secret(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Option<SecretString> {
    resolve_decider_secret_with_runtime(config, None, secret_store).await
}

#[cfg(test)]
mod tests {
    use symbiosis_os::FakeDesktop;
    use symbiosis_protocol::{Mode, ThemePreset, ThemeSpec};
    use symbiosis_providers::ProviderKind;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn config_toml_round_trips_and_enforces_0600_permissions() {
        let temp_dir = std::env::temp_dir().join(format!("symbiosis-cfg-test-{}", Uuid::new_v4()));
        let cfg_path = temp_dir.join("config.toml");

        let cfg = SymbiosisConfig {
            default_mode: Mode::Assist,
            selected_brain: Some("account:agy".to_owned()),
            safety: symbiosis_protocol::SafetyPolicyConfig::hands_free_auto(),
            provider: ProviderConfig::for_preset(ProviderKind::Anthropic),
            decider: DeciderConfig::for_kind(DeciderKind::GeminiDecision2),
            voice: VoiceConfig {
                mode: VoiceMode::GeminiLive,
                input_mode: VoiceInputMode::HandsFreeVad,
                api_key_env: Some("GEMINI_API_KEY".to_owned()),
                secret_store_key: Some("voice.gemini_live.api_key".to_owned()),
                triple_clap_stop: true,
                voice_guard_enabled: true,
                talkback_enabled: true,
            },
            grounder: GrounderConfig::default(),
            cli_bridge: CliBridgeSettings {
                enabled: true,
                preset: CliBridgePreset::CodexAppServer,
                binary: "codex".to_owned(),
                disable_builtin_tools: true,
                disable_mcp_servers: true,
                kill_on_tool_attempt: true,
            },
            theme: ThemeSpec::from_preset(ThemePreset::Aurora),
            excluded_apps: vec!["1Password".to_owned(), "Bitwarden".to_owned()],
        };

        cfg.save_to_path(&cfg_path).expect("save config.toml");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "config.toml MUST have 0600 permissions");
        }

        let loaded = SymbiosisConfig::load_or_default(&cfg_path).expect("load config.toml");
        assert_eq!(loaded, cfg);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn config_refuses_unknown_fields_and_plaintext_api_keys() {
        // 1. Unknown top-level api_key rejected by deny_unknown_fields.
        let bad_toml = r#"
default_mode = "confirm_risky"
api_key = "sk-live-never-allowed"
"#;
        assert!(SymbiosisConfig::from_toml_str(bad_toml).is_err());

        // 2. Unknown nested provider.api_key rejected by deny_unknown_fields.
        let bad_nested = r#"
[provider]
preset = "openai"
api_key = "sk-proj-secret"
"#;
        assert!(SymbiosisConfig::from_toml_str(bad_nested).is_err());

        // 3. Raw secret placed in api_key_env refused before serialization.
        let mut cfg = SymbiosisConfig::default();
        cfg.provider.api_key_env = Some("sk-proj-1234567890abcdef".to_owned());
        assert!(matches!(
            cfg.to_toml_string(),
            Err(ConfigError::PlaintextSecretRejected { .. })
        ));

        // 4. Raw Google key placed in secret_store_key refused.
        let mut cfg2 = SymbiosisConfig::default();
        cfg2.decider.secret_store_key = Some("AIzaSySuperSecretKey12345".to_owned());
        assert!(matches!(
            cfg2.to_toml_string(),
            Err(ConfigError::PlaintextSecretRejected { .. })
        ));

        // 5. Embedded credentials in base_url refused.
        let mut cfg3 = SymbiosisConfig::default();
        cfg3.provider.base_url = Some("https://user:pass@api.openai.com/v1".to_owned());
        assert!(matches!(
            cfg3.validate(),
            Err(ConfigError::PlaintextSecretRejected { .. })
        ));

        // 6. Query-string API key in base_url refused.
        let mut cfg4 = SymbiosisConfig::default();
        cfg4.provider.base_url =
            Some("https://generativelanguage.googleapis.com?key=AIzaSecret".to_owned());
        assert!(matches!(
            cfg4.validate(),
            Err(ConfigError::PlaintextSecretRejected { .. })
        ));

        // 7. CLI bridge enabled with weakened sandbox refused.
        let mut cfg5 = SymbiosisConfig::default();
        cfg5.cli_bridge.enabled = true;
        cfg5.cli_bridge.kill_on_tool_attempt = false;
        assert!(matches!(
            cfg5.validate(),
            Err(ConfigError::Validation { .. })
        ));
    }

    #[tokio::test]
    async fn resolves_secrets_from_secret_store_without_storing_in_toml() {
        let store = FakeDesktop::default();
        store
            .put_secret("provider.openai.api_key", "sk-vault-only-secret")
            .await
            .expect("put secret");

        let cfg = SymbiosisConfig {
            provider: ProviderConfig::for_preset(ProviderKind::OpenAi),
            ..SymbiosisConfig::default()
        };
        let toml_text = cfg.to_toml_string().expect("serialize");
        assert!(!toml_text.contains("sk-vault-only-secret"));

        let resolved = resolve_provider_secret(&cfg, Some(&store))
            .await
            .expect("secret resolved from store");
        assert_eq!(resolved.expose(), "sk-vault-only-secret");
    }
}
