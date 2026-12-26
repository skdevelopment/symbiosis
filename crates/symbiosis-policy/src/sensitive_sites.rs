//! `SensitiveSiteGuard` — curated, extensible guard covering 90+ high-risk banking,
//! password-vault, cloud-IAM, crypto-wallet, and identity/auth domains and window titles.
//!
//! Forces capture blackout and/or hard human confirmation whenever Symbiosis observes or
//! approaches a sensitive web domain or application surface (OWASP Agentic ASI10).

use serde::{Deserialize, Serialize};
use symbiosis_protocol::TargetRef;

use crate::normalize::normalize_confusables;

/// High-risk domain/window category enforced by [`SensitiveSiteGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveCategory {
    BankingAndFinance,
    PasswordVault,
    CloudIamAndInfra,
    CryptoWalletAndExchange,
    IdentityAndAuth,
}

/// Enforcement decision returned by [`SensitiveSiteGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SensitiveSiteDecision {
    Allow,
    HardConfirmation {
        category: SensitiveCategory,
        matched_rule: String,
        reason: String,
    },
    CaptureBlackoutAndConfirm {
        category: SensitiveCategory,
        matched_rule: String,
        reason: String,
    },
}

impl SensitiveSiteDecision {
    pub fn requires_blackout(&self) -> bool {
        matches!(self, Self::CaptureBlackoutAndConfirm { .. })
    }

    pub fn requires_hard_confirmation(&self) -> bool {
        !matches!(self, Self::Allow)
    }
}

/// Custom domain or title rule added to [`SensitiveSiteGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveRule {
    pub pattern: String,
    pub category: SensitiveCategory,
    pub force_capture_blackout: bool,
}

struct BuiltinRule {
    pattern: &'static str,
    category: SensitiveCategory,
    force_capture_blackout: bool,
}

const BUILTIN_DOMAIN_RULES: &[BuiltinRule] = &[
    // --- Banking & Finance (32 domains) ---
    BuiltinRule {
        pattern: "chase.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "bankofamerica.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "wellsfargo.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "citi.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "capitalone.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "usbank.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "pnc.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "td.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "hsbc.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "barclays.co.uk",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "lloydsbank.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "natwest.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "santander.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "mabanque.bnpparibas",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "deutsche-bank.de",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "ing.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "revolut.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "wise.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "paypal.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "dashboard.stripe.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "schwab.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "fidelity.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "vanguard.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "robinhood.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "interactivebrokers.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "mercury.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "brex.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "americanexpress.com",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "commbank.com.au",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "anz.com.au",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "westpac.com.au",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "nab.com.au",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    // --- Password Vaults (12 domains) ---
    BuiltinRule {
        pattern: "1password.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "bitwarden.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "lastpass.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "dashlane.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "keepersecurity.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "nordpass.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "pass.proton.me",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "roboform.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "enpass.io",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "passbolt.com",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "bitwarden.eu",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "1password.eu",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    // --- Cloud IAM & Infrastructure Consoles (16 domains) ---
    BuiltinRule {
        pattern: "console.aws.amazon.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "signin.aws.amazon.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "console.cloud.google.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "portal.azure.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "entra.microsoft.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "dash.cloudflare.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "cloud.digitalocean.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "console.hetzner.cloud",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "app.terraform.io",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "vault.hashicorp.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "vercel.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "dashboard.render.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "fly.io",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "console.anthropic.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "platform.openai.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    BuiltinRule {
        pattern: "aistudio.google.com",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: false,
    },
    // --- Crypto Wallets & Exchanges (16 domains) ---
    BuiltinRule {
        pattern: "coinbase.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "binance.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "kraken.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "gemini.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "okx.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "bybit.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "kucoin.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "crypto.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "metamask.io",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "phantom.app",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "ledger.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "trezor.io",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "safe.global",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "app.uniswap.org",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "rabby.io",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "exodus.com",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    // --- Identity Providers & Auth Portals (16 domains) ---
    BuiltinRule {
        pattern: "accounts.google.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "login.microsoftonline.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "login.live.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "appleid.apple.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "account.apple.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "okta.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "auth0.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "duosecurity.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "onelogin.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "pingidentity.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "account.proton.me",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "id.atlassian.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "login.gov",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "my.gov.au",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "sso.godaddy.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "signin.idp.com",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
];

const BUILTIN_TITLE_RULES: &[BuiltinRule] = &[
    BuiltinRule {
        pattern: "1password",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "bitwarden",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "keepass",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "keychain access",
        category: SensitiveCategory::PasswordVault,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "secret recovery phrase",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "seed phrase",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "metamask notification",
        category: SensitiveCategory::CryptoWalletAndExchange,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "two-factor authentication",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "verify your identity",
        category: SensitiveCategory::IdentityAndAuth,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "aws iam",
        category: SensitiveCategory::CloudIamAndInfra,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "online banking",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: true,
    },
    BuiltinRule {
        pattern: "wire transfer",
        category: SensitiveCategory::BankingAndFinance,
        force_capture_blackout: false,
    },
];

/// Curated, extensible guard for banking, password vaults, cloud IAM, crypto wallets, and auth.
#[derive(Debug, Default, Clone)]
pub struct SensitiveSiteGuard {
    custom_domain_rules: Vec<SensitiveRule>,
    custom_title_rules: Vec<SensitiveRule>,
}

impl SensitiveSiteGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of built-in curated domains protected out of the box.
    pub const fn builtin_domain_count() -> usize {
        BUILTIN_DOMAIN_RULES.len()
    }

    /// Adds a custom sensitive domain rule (matches exact domain and subdomains).
    #[must_use]
    pub fn with_domain_rule(
        mut self,
        domain: impl Into<String>,
        category: SensitiveCategory,
        force_capture_blackout: bool,
    ) -> Self {
        self.custom_domain_rules.push(SensitiveRule {
            pattern: normalize_host(&domain.into()),
            category,
            force_capture_blackout,
        });
        self
    }

    /// Adds a custom sensitive window-title substring rule.
    #[must_use]
    pub fn with_title_rule(
        mut self,
        title_substring: impl Into<String>,
        category: SensitiveCategory,
        force_capture_blackout: bool,
    ) -> Self {
        self.custom_title_rules.push(SensitiveRule {
            pattern: normalize_confusables(&title_substring.into()),
            category,
            force_capture_blackout,
        });
        self
    }

    /// Evaluates a domain/URL and/or window title against built-in and custom rules.
    pub fn evaluate(
        &self,
        domain_or_url: Option<&str>,
        window_title: Option<&str>,
    ) -> SensitiveSiteDecision {
        if let Some(raw_domain) = domain_or_url {
            let host = normalize_host(raw_domain);
            if !host.is_empty() {
                for rule in &self.custom_domain_rules {
                    if domain_matches(&host, &rule.pattern) {
                        return build_decision(
                            rule.category,
                            &rule.pattern,
                            rule.force_capture_blackout,
                            format!(
                                "domain '{host}' matched custom sensitive rule '{}'",
                                rule.pattern
                            ),
                        );
                    }
                }
                for rule in BUILTIN_DOMAIN_RULES {
                    if domain_matches(&host, rule.pattern) {
                        return build_decision(
                            rule.category,
                            rule.pattern,
                            rule.force_capture_blackout,
                            format!("domain '{host}' matched sensitive rule '{}'", rule.pattern),
                        );
                    }
                }
            }
        }

        if let Some(raw_title) = window_title {
            let title = normalize_confusables(raw_title);
            if !title.is_empty() {
                for rule in &self.custom_title_rules {
                    if !rule.pattern.is_empty() && title.contains(&rule.pattern) {
                        return build_decision(
                            rule.category,
                            &rule.pattern,
                            rule.force_capture_blackout,
                            format!(
                                "window title matched custom sensitive pattern '{}'",
                                rule.pattern
                            ),
                        );
                    }
                }
                for rule in BUILTIN_TITLE_RULES {
                    if title.contains(rule.pattern) {
                        return build_decision(
                            rule.category,
                            rule.pattern,
                            rule.force_capture_blackout,
                            format!("window title matched sensitive pattern '{}'", rule.pattern),
                        );
                    }
                }
            }
        }

        SensitiveSiteDecision::Allow
    }

    /// Evaluates a [`TargetRef`] (domain, `app_name`, and optional label/title).
    pub fn evaluate_target(&self, target: &TargetRef) -> SensitiveSiteDecision {
        let combined_title = match &target.label {
            Some(lbl) if !lbl.is_empty() => format!("{} {}", target.app_name, lbl),
            _ => target.app_name.clone(),
        };
        self.evaluate(target.domain.as_deref(), Some(&combined_title))
    }
}

fn build_decision(
    category: SensitiveCategory,
    matched_rule: &str,
    force_blackout: bool,
    reason: String,
) -> SensitiveSiteDecision {
    if force_blackout {
        SensitiveSiteDecision::CaptureBlackoutAndConfirm {
            category,
            matched_rule: matched_rule.to_owned(),
            reason,
        }
    } else {
        SensitiveSiteDecision::HardConfirmation {
            category,
            matched_rule: matched_rule.to_owned(),
            reason,
        }
    }
}

fn normalize_host(raw: &str) -> String {
    let folded = normalize_confusables(raw);
    let trimmed = folded.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_part)| host_part);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host.trim_matches('.').to_owned()
}

fn domain_matches(host: &str, rule: &str) -> bool {
    host == rule || host.ends_with(&format!(".{rule}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curates_at_least_80_sensitive_domains() {
        assert!(
            SensitiveSiteGuard::builtin_domain_count() >= 80,
            "expected >= 80 curated domains, got {}",
            SensitiveSiteGuard::builtin_domain_count()
        );
    }

    #[test]
    fn enforces_blackout_on_banking_vault_iam_crypto_and_auth() {
        let guard = SensitiveSiteGuard::new();

        let bank = guard.evaluate(Some("https://secure.chase.com/web/auth"), None);
        assert!(bank.requires_blackout());
        assert!(matches!(
            bank,
            SensitiveSiteDecision::CaptureBlackoutAndConfirm {
                category: SensitiveCategory::BankingAndFinance,
                ..
            }
        ));

        let vault = guard.evaluate(Some("my.1password.com"), None);
        assert!(vault.requires_blackout());

        let iam = guard.evaluate(Some("console.aws.amazon.com"), None);
        assert!(iam.requires_blackout());

        let crypto = guard.evaluate(Some("pro.coinbase.com"), None);
        assert!(crypto.requires_blackout());

        let auth = guard.evaluate(Some("accounts.google.com"), None);
        assert!(auth.requires_blackout());

        // Homoglyph-obfuscated domain (`сhase.com` with Cyrillic `с`) is still caught!
        let spoofed = guard.evaluate(Some("\u{0441}hase.com"), None);
        assert!(spoofed.requires_blackout());

        // Non-matching domain suffix must NOT false-positive.
        assert_eq!(
            guard.evaluate(Some("not-chase.com"), Some("Blog Post")),
            SensitiveSiteDecision::Allow
        );
    }

    #[test]
    fn supports_custom_domain_and_title_extensions() {
        let guard = SensitiveSiteGuard::new()
            .with_domain_rule(
                "corp-treasury.internal",
                SensitiveCategory::BankingAndFinance,
                true,
            )
            .with_title_rule("ssh key passphrase", SensitiveCategory::PasswordVault, true);

        assert!(
            guard
                .evaluate(Some("app.corp-treasury.internal"), None)
                .requires_blackout()
        );
        assert!(
            guard
                .evaluate(None, Some("Enter SSH Key Passphrase"))
                .requires_blackout()
        );
        assert_eq!(
            guard.evaluate(Some("docs.rs"), Some("tokio")),
            SensitiveSiteDecision::Allow
        );
    }

    #[test]
    fn normalizes_userinfo_query_fragment_and_bracketed_ipv6_urls() {
        let guard = SensitiveSiteGuard::new();

        for url in [
            "https://user@chase.com/",
            "https://user:pass@chase.com:443/transfer",
            "https://chase.com?next=/transfer",
            "https://chase.com#login",
            "https://alice@accounts.google.com?continue=1",
        ] {
            assert!(
                guard.evaluate(Some(url), None).requires_blackout(),
                "sensitive URL '{url}' must trigger capture blackout"
            );
        }

        // Bracketed IPv6 literal with port parses cleanly without panicking.
        assert_eq!(normalize_host("http://[::1]:8080/health"), "::1");
    }
}
