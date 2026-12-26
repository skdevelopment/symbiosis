# Security Policy

## Reporting a Vulnerability

Symbiosis operates directly on desktop input, screen capture, audio, and local IPC boundaries. Security bugs are treated as release-blocking priorities.

**Please do not open public GitHub issues for suspected security vulnerabilities.**

Instead:
1. Use [GitHub Private Vulnerability Reporting](https://github.com/skdevelopment/symbiosis/security/advisories/new) (Security Advisories), or contact the maintainers directly via the security address listed in the repository profile.
2. Include reproduction steps, affected crate(s) or OS target(s), and impact assessment.
3. We aim to acknowledge reports within **48 hours** and provide an initial remediation plan within **7 days**.

## Core Security Invariants

Symbiosis enforces the following non-negotiable invariants in code and CI:

1. **Unforgeable Approvals (`symbiosis-policy`):** `ReviewApproval` cannot be constructed outside `ApprovalAuthority` (verified by a `compile_fail` doctest). Every approval requires a verified `ChallengeNonce`, `>= 350 ms` post-show arming dwell, scroll-to-read completion for overflowing details, fresh physical pointer/key press-release, and **server-side live TOCTOU verification** inside `symbiosis-broker` (`<= 2%` pixel delta and unchanged target window/bounds). Timeouts **always deny**.
2. **Privilege Separation & Capture-Exclusion Honesty:** `symbiosis-approval` (broker-spawned confirmation pill), `symbiosis-broker` (policy & execution daemon), `symbiosis-supervisor` (watchdog holding atomic `InputLedger`), and `apps/desktop` (low-trust Tauri v2 Studio UI with strict CSP and split per-window capabilities) run as isolated processes. `bridge.json` does **not** expose `approval_key_hex`, and `apps/desktop` never holds HMAC signing keys or fabricates `ToctouSnapshot`s. Window capture exclusion is enforced on macOS (`NSWindowSharingNone`) and Windows (`WDA_EXCLUDEFROMCAPTURE`); on Linux (Wayland & X11), GTK3/WebKitGTK `set_content_protected(true)` is unavailable and honestly reported as `approval_capture_exclusion: false` in diagnostics and the UI.
3. **Deterministic L0 Safety Floor:** Destructive shell patterns, credential access, payment/send/delete actions, system settings mutations, and obfuscated commands are classified deterministically before any model decision is consulted.
4. **User-Only Scope & Memory Provenance:** `ScopeGuard` is derived strictly from `Origin::User` intent before untrusted screen/DOM/OCR content enters model context. Persistent memory rejects non-user origins.
5. **Pre-Encode Privacy Masking & Secret Hygiene:** Password fields (`IsPassword` / `AXSecureTextField` / `ROLE_PASSWORD_TEXT` with +4 px padding) and vault windows are blacked out before image encoding. Text pipelines run `PrivacyRedactor` (Luhn credit cards, IBAN, JWT/API keys/PEM blocks). Secret buffers use `zeroize`. Linux secret storage rejects weak plaintext fallback backends.
6. **Loopback & MCP Hardening:** All loopback HTTP/WS endpoints enforce `LocalOriginGuard` (loopback `Host`, strict `Origin`, `Sec-Fetch-Site` check) plus constant-time Bearer authentication. MCP tools enforce Observe-First single-use 30-second epoch tokens and structurally cannot approve consequential actions.
7. **Hardware Preemption & Anti-Double-Submit:** `MotionRing` physical mouse takeover and `Esc×2` preempt execution in `<5 ms`. `CommitGuard` prevents accidental duplicate sends, payments, and deletes.

For the full OWASP Agentic ASI01–10 threat mapping, see [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).
