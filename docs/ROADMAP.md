# Symbiosis Roadmap

Symbiosis is developed in six clean, verifiable milestones. Each milestone keeps the core workspace and Tauri v2 desktop shell green across macOS, Windows, and Linux (Wayland + X11).

---

## Milestone 0 — Foundation, Contracts & Security Core *(Completed)*
- Dual **MIT OR Apache-2.0** licensing, `README`, `SECURITY`, `CONTRIBUTING`, and architecture/security/decision specs.
- Pure-Rust Edition 2024 multi-crate workspace (13 crates) with strict workspace lints (`unsafe_code = "deny"`, `clippy::pedantic`) and size+speed release profiles.
- Security core in `symbiosis-policy`: compile-time sealed `ReviewApproval` (`compile_fail` doctest), L0 `SafetyGate`, user-only `ScopeGuard`, `PrivacyRedactor`, `SensitiveSiteGuard` (92 domains), `CommitGuard`, `MemoryProvenanceGate`, and Ed25519 `SignedUpdateVerifier`.
- System-1 `Decider` trait, `BiasCancelingDecider`, `FailClosedDecider`, `LocalDecider`, and typed cloud/local wire codecs.
- Cross-OS trait contracts, `FakeDesktop`, `A->B->A` caret-flicker detector, `MotionRing`, `VoiceGuard`, `LocalOriginGuard`, stdio MCP server, `symbiosis-approval`, `symbiosis-supervisor` atomic `InputLedger`, `symbiosis-broker`, and `symbiosis-cli`.

---

## Milestone 1 — Three-OS Native Capture, A11y & Foreground/Background Input Drivers *(Completed)*
- **Foreground Voice-First Control (#1 Primary):** Full-desktop pointer & keyboard injection across macOS, Windows, and Linux (Wayland `zwlr_virtual_pointer`/`zwp_virtual_keyboard`/Portal + X11 `XTest`), with `<5 ms` hardware preemption (`MotionRing`, `Esc×2`).
- **Best-Effort Background Bonus:** Opportunistic non-hijacking execution (`AXPress`, UIA `InvokePattern`, AT-SPI `Action`) falling back transparently to foreground control.
- **3-OS Native Drivers:** macOS (`AXUIElement`, `CGEventTap`, Keychain), Windows (`DXGI`/GDI, raw COM `IUIAutomation2`, Raw Input, Credential Manager/DPAPI), Linux Wayland + X11 (`wlr-screencopy`/Portal, `zbus` `AT-SPI2`, `org.freedesktop.secrets`).
- Pre-JPEG password (+4 px) & vault blackout pipeline integrated into `CaptureDriver`.

---

## Milestone 2 — Voice Pipeline & Dual-Brain Execution Loop *(Completed)*
- Pure-Rust **PBFDAF AEC** + **`SpeechBandVad`** + triple-clap emergency stop + local **`whisper.cpp`** (`whisper-server` / `whisper-cli`) offline CPU STT + PipeWire / optional `cpal` (`--features native-audio`) mic capture.
- Cloud full-duplex Live WebSockets (`Gemini Live`, `OpenAI Realtime`, `Qwen Omni Realtime`) and `VoiceGuard` completion audio gate.
- Live HTTP/WS `reqwest` (`rustls-tls`) adapters for System-1 deciders (Gemini 2.5 Flash-Lite logprobs default + local Ollama logprobs fallback + opt-in custom decision URLs) and zero-SDK BYOK/local Planner providers + signed-in CLI bridges (`agy`, `codex`, `acp`, opt-in `claude`).
- 3-Tier Grounding Funnel (T0 grammar/AX -> T1 A11y+OCR -> T2 System-1 `choice` -> T3 VLM / local VLA with 2× crop zoom and `LabelContradictionGuard`).

---

## Milestone 3 — Native Liquid Glass HUD & Tauri v2 Replay/Workflows Studio *(Completed)*
- Native click-through Liquid Glass HUD & Floating Dynamic Island backends (`tiny-skia` on AppKit `NSPanel`, Win32 `UpdateLayeredWindow`, Wayland `wlr-layer-shell`, X11 `XShape`) honoring the shared `ThemeSpec` and mandatory anti-spoofing marks.
- Live Tauri v2 Studio wiring to loopback HTTP/WS/SSE API: Talk & Act console, Replay Studio, Voice Workflows, Accounts & Providers, Voice & Mic, Safety (`Hands-Free Auto`) & Approvals, Appearance/Theme Engine sync, and Host Diagnostics + MCP Quick-Connect.

---

## Milestone 4 — First-Class Accounts, Hands-Free Auto & Live Voice Wiring *(Completed)*
- Zero-API-key signed-in accounts (`agy` Antigravity, `codex`, `acp`, opt-in `claude`) and `symbiosis accounts` / `config` / `connect` CLI commands.
- `Hands-Free Auto` safety profile with locked Delete/Pay/Shell/Credentials invariants and live `LiveVoiceController` broker wiring.
- Automated OWASP Agentic ASI01–10 red-team and ReDoS/latency benchmark suites (`docs/BENCHMARKS.md`).

---

## Milestone 5 — Production Hardening, Audit Remediation & Signed Public Release *(Current Milestone)*
- **Track A (Security & Approval Isolation):** Broker-spawned native `symbiosis-approval` with server-side live TOCTOU, dropping `approval_key_hex` from `bridge.json`, hardening `SafetyGate`, `ScopeGuard`, `LocalOriginGuard`, MCP, `SignedUpdateVerifier`, and `symbiosis-supervisor`.
- **Track B (Live Talk-to-Act Runtime & AI):** Fixing live Gemini/OpenAI Realtime voice VAD/transcription, `agy acp`/`codex` JSON-RPC handshakes, Gemini 2.5 Flash-Lite logprobs default decider, persistent `Orchestrator` with screenshot grounding, and hot-reload secret wiring.
- **Track C (3-OS Drivers & Overlays):** Fixing Linux AT-SPI2 role/state constants, real `LinuxSecretStore` DH-AES encryption, Wayland preemption & HiDPI capture, macOS/Win32 overlay thread-safety, and unified scroll conventions.
- **Track D (Tauri Desktop, CI/Release & Docs):** Strict per-window Tauri capabilities, async off-main-thread commands, byte-safe chunked HTTP, Wayland hotkey gating, live SSE reconnect & `SessionEvent` routing, WCAG AA light-mode contrast, 3-OS `desktop-tauri-rust` CI, fixed Ed25519/codesign release pipeline with bundled sidecars, and full documentation reconciliation.
- **v1.0 Readiness:** Stabilized `symbiosis-protocol` v1 wire schema, reproducible signed releases across Linux/macOS/Windows, and published benchmark & security reports.
