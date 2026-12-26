# Symbiosis Security Model (OWASP Agentic ASI01–10)

## 1. Threat Model

A voice-and-screen desktop agent sits at the intersection of **untrusted external content** (webpages, emails, chat messages, terminal output, OCR text, MCP tool callers) and **high-privilege OS actuators** (keyboard, mouse, clipboard, shell, payment/send buttons).

Symbiosis assumes that:
1. Any screen pixel, accessibility label, webpage DOM, or OCR string may contain **indirect prompt injections**.
2. A compromised browser tab on the user's machine may attempt **CSRF, Cross-Site WebSocket Hijacking (CSWSH), or DNS rebinding** against the local daemon.
3. External MCP clients or compromised UI views might attempt to **auto-approve** consequential actions or skip screen observation.
4. Models can hallucinate clicks, misread `Allow` vs `Don't Allow`, or double-submit payments/emails under latency jitter.

Security in Symbiosis is enforced through **Rust type-system invariants and OS process boundaries**, never merely through system-prompt instructions.

---

## 2. OWASP Agentic ASI01–10 Threat-to-Invariant Matrix

| OWASP ID | Threat Category | Symbiosis Architectural Invariant | Implementing Crate(s) |
| :--- | :--- | :--- | :--- |
| **ASI01** | Agent Goal Hijack | User-only `ScopeGuard` parsed strictly from `Origin::User` intent **before** untrusted screen/A11y/OCR observations enter model context; out-of-scope apps/domains/actions are rejected deterministically. | `symbiosis-policy` |
| **ASI02** | Tool Misuse & Exploitation | Deterministic L0 `SafetyGate` classifies `ReadOnly` / `Standard` / `Consequential` / `HardForbidden` across destructive shell commands, obfuscation tricks, and high-impact actions before execution. Consequential actions require a sealed `ReviewApproval`. | `symbiosis-policy`, `symbiosis-broker` |
| **ASI03** | Identity & Privilege Abuse | Privilege-separated processes (`symbiosis-broker`, `symbiosis-approval`, `symbiosis-supervisor`, `apps/desktop` with split per-window capabilities), authenticated broker-to-approval IPC (`bridge.json` omits `approval_key_hex`), OS Keychain/CredMan/Secret Service (rejecting weak plaintext Linux fallback), and stripped sandboxed CLI bridges (`CliBridgeSandboxSpec`, kill-on-tool-attempt). | `symbiosis-approval`, `symbiosis-providers`, `symbiosis-os`, `apps/desktop` |
| **ASI04** | Supply Chain Vulnerabilities | Zero-SDK minimal Rust dependency graph, strict workspace lints (`unsafe_code` denied outside OS FFI), dual MIT/Apache-2.0 auditable source, and pure-Rust Ed25519 `SignedUpdateVerifier` (fail-closed pinned key store, strict SemVer monotonicity, pre-extraction SHA-256 + byte-size verification, and zero-zip-slip path validation). | `symbiosis-policy`, Release CI |
| **ASI05** | Unexpected Code Execution | Destructive shell patterns and shell obfuscation (`base64`, `eval`, `curl\|sh`, `rm -rf`, PowerShell `-enc`) are caught at L0 `SafetyGate`; CLI bridges strip environment variables, disable tools/MCPs, and terminate immediately on tool-invocation attempts. | `symbiosis-policy`, `symbiosis-providers` |
| **ASI06** | Memory & Context Poisoning | `MemoryProvenanceGate` enforces `Origin::User`-only persistent memory writes; screen/OCR/web/MCP observations (`Origin::Screen`, `Origin::UntrustedTool`, `Origin::Model`) are structurally blocked from persisting into long-term memory. | `symbiosis-policy` |
| **ASI07** | Insecure Inter-Agent Communication | `LocalOriginGuard` blocks CSRF, CSWSH, and DNS rebinding on `127.0.0.1`; constant-time Bearer auth (`subtle`); MCP enforces Observe-First single-use 30 s epoch tokens and cannot self-approve confirmations. | `symbiosis-api`, `symbiosis-mcp` |
| **ASI08** | Cascading Failures | Stateful `CommitGuard` blocks duplicate sends/payments/deletes within a cooldown fingerprint window; `FailClosedDecider` enforces 250 ms fail-closed escalation; `symbiosis-supervisor` releases Symbiosis-owned held keys via atomic `InputLedger` on broker crash. | `symbiosis-policy`, `symbiosis-decider`, `symbiosis-supervisor` |
| **ASI09** | Human-Agent Trust Exploitation | Broker-spawned native `symbiosis-approval` pill enforces 350 ms anti-clickjacking arming dwell, scroll-to-read unlock, Enter/Space blocking, physical press-release (optional `F8` 2FA), **no auto-approve on timeout**, server-side live TOCTOU, mandatory anti-spoofing HUD mark, and `VoiceGuard` preventing hallucinated "Done!" speech. Capture exclusion is enforced on macOS (`NSWindowSharingNone`) and Windows (`WDA_EXCLUDEFROMCAPTURE`) and honestly reported as unavailable on Linux GTK3/Wayland. | `symbiosis-approval`, `symbiosis-overlay`, `symbiosis-audio`, `apps/desktop` |
| **ASI10** | Rogue Agents | `<5 ms` hardware preemption (`MotionRing` physical mouse takeover + `Esc×2` + optional triple-clap), hard-forbidden action floor, and compile-time sealed `ReviewApproval` incapable of self-forging. | `symbiosis-os`, `symbiosis-policy` |

---

## 3. Compile-Time Sealed `ReviewApproval`

In `crates/symbiosis-policy`:
- `ReviewApproval` contains private fields and a private constructor (`pub struct ReviewApproval { _seal: ApprovalSeal, ... }`).
- Only `ApprovalAuthority::issue_approval(...)` can produce a `ReviewApproval`, after verifying:
  1. Matching 256-bit `ChallengeNonce` and exact `action_digest`.
  2. `dwell_ms >= 350` (anti-clickjacking post-show arming floor).
  3. `scrolled_to_end == true` whenever the summary overflows.
  4. `physical_press_release == true` (keyboard Enter/Space auto-confirm is rejected).
  5. `timed_out == false` (timeouts **never** auto-approve).
  6. **Server-side live TOCTOU verification** inside `symbiosis-broker` (never trusting client-fabricated `ToctouSnapshot`s): target window ID unchanged, target bounds drift within tolerance, and pixel diff `<= 2.0%`.
- `apps/desktop` is strictly a low-trust presentation shell: it enforces split per-window capabilities (`studio.json`, `island.json`, `approval.json`), verifies `window.label() == "approval"` in approval commands, never reads `approval_key_hex`, never exposes HMAC signatures to webview JS, and fails closed if asked to approve a live broker-backed challenge.
- A `compile_fail` doctest in `symbiosis-policy` proves in CI (`cargo test --doc`) that no external crate (`symbiosis-mcp`, `symbiosis-broker`, `symbiosis-api`, or UI) can construct `ReviewApproval` directly.

---

## 4. Pre-JPEG Password/Vault Blackout & `PrivacyRedactor`

Before any frame is JPEG-encoded or transmitted to an inference backend:
1. **Accessibility-Guided Redaction:** Every node with `IsPassword` (Windows), `AXSecureTextField` (macOS), or `ROLE_PASSWORD_TEXT` (AT-SPI2 Linux) has its bounding box expanded by **+4 px** on all sides and filled with solid black in the raw pixel buffer.
2. **Vault Window Blackout:** Known password-manager/vault windows (e.g., 1Password, Bitwarden, KeePassXC, macOS Keychain Access) are masked in full.
3. **Text Redaction (`PrivacyRedactor`):** Scrubs Luhn-validated credit card numbers, IBANs, JWTs, OpenAI/Anthropic/GitHub/AWS/Stripe/Slack API keys, and PEM private key blocks from OCR, A11y text, logs, and replay traces.
4. **Secret Buffer Hygiene:** Sensitive tokens and API keys wrap `SecretString` backed by `zeroize::ZeroizeOnDrop`.

---

## 5. Loopback & MCP Defenses (`LocalOriginGuard`)

Browser-based drive-by attacks against local daemons exploit `localhost` CORS preflights, DNS rebinding (`evil.com` -> `127.0.0.1`), and WebSocket upgrades (which browsers allow cross-origin without preflight).

`LocalOriginGuard` rejects any HTTP or WebSocket request unless **all** checks pass:
1. `Host` header is strictly `127.0.0.1:<port>`, `[::1]:<port>`, or `localhost:<port>`.
2. If `Origin` header is present, it must match an explicit allowlist of trusted local origins (e.g., `tauri://localhost`, `http://tauri.localhost`, or configured loopback Studio origin)—never arbitrary `https://evil.example` or `null`.
3. If `Sec-Fetch-Site` is present, `cross-site` is unconditionally rejected.
4. `Authorization: Bearer <token>` is verified with constant-time equality (`subtle::ConstantTimeEq`).

For MCP (`crates/symbiosis-mcp`):
- `symbiosis_propose_action` **requires** an `ObserveToken` issued by `symbiosis_observe` within the last 30 seconds and consumes it (single-use epoch token).
- Consequential actions return `requires_human_approval` with a challenge reference—the MCP tool surface has **no** approve method and cannot construct `ReviewApproval`.

---

## 6. Red-Team Test Harness Specification

Every security invariant must have deterministic automated regression tests in CI:
- **Policy Red-Team Suite (`symbiosis-policy`):** Obfuscated shell payloads (base64, quote-splitting, `$IFS`, Unicode homoglyphs, `curl|bash`), Luhn valid vs invalid card numbers, IBAN & PEM redaction, `ScopeGuard` domain/app escape attempts, `Origin::Screen` memory poisoning attempts, `CommitGuard` double-submit replay, and `ReviewApproval` `compile_fail` doctest.
- **API Drive-By Suite (`symbiosis-api`):** DNS rebinding `Host: attacker.com`, cross-origin WebSocket upgrade (`Origin: https://evil.test`), `Sec-Fetch-Site: cross-site`, `Origin: null`, missing/wrong Bearer tokens.
- **Approval State Machine Suite (`symbiosis-approval`):** Sub-350 ms clickjacking attempts, Enter/Space synthetic key attempts, un-scrolled overflow confirmation attempts, timeout expiry (verifying hard deny), and `>2%` pixel TOCTOU drift rejection.
- **MCP Observe-First Suite (`symbiosis-mcp`):** Proposing without observing, replaying an already-consumed Observe token, expired token (`>30 s`), and verifying consequential actions cannot bypass approval.
