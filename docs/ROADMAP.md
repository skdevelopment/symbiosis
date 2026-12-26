# Symbiosis Roadmap

Symbiosis is developed in six clean, verifiable milestones. Each milestone keeps the core workspace green across macOS, Windows, and Linux (Wayland + X11).

---

## Milestone 0 — Foundation, Contracts & Security Core *(Current Milestone)*
- Dual **MIT OR Apache-2.0** licensing, `README`, `SECURITY`, `CONTRIBUTING`, and deep specs (`ARCHITECTURE`, `DECISION-MODELS`, `SECURITY-MODEL`, `ROADMAP`).
- Pure-Rust Edition 2024 multi-crate workspace (13 crates) with strict workspace lints and size+speed release profiles.
- Real working security core in `symbiosis-policy`: compile-time sealed `ReviewApproval` (`compile_fail` doctest), L0 `SafetyGate`, user-only `ScopeGuard`, `PrivacyRedactor` (Luhn/IBAN/API/PEM + `zeroize`), `CommitGuard`, `MemoryProvenanceGate`.
- System-1 `Decider` trait, `BiasCancelingDecider`, `FailClosedDecider`, `LocalDecider`, and typed cloud/local wire codecs.
- Cross-OS trait contracts, `FakeDesktop`, `A->B->A` caret-flicker detector, `MotionRing`, `VoiceGuard`, `LocalOriginGuard`, stdio MCP server, `symbiosis-approval` state machine, `symbiosis-supervisor` atomic `InputLedger`, `symbiosis-broker`, and `symbiosis-cli`.
- Tauri v2 + React + TypeScript + Tailwind **Liquid Glass** **Replay & Workflows Studio** + **Floating Dynamic Island** + shared **Theme Engine** (`ThemeSpec` + curated presets + custom color/glass controls) + cross-OS GitHub Actions CI.

---

## Milestone 1 — Three-OS Native Capture, A11y & Foreground/Background Input Drivers
- **Foreground Voice-First Control (#1 Primary):** Full-desktop pointer & keyboard injection across macOS (`CGEventPostToPid`), Windows (tagged `SendInput`), and Linux Wayland (`zwlr_virtual_pointer`/`zwp_virtual_keyboard` + dynamic spare-keycode XKB Unicode + Portal `RemoteDesktop`/`libei`) & X11 (`XTest`), with always-on `<5 ms` hardware preemption (`MotionRing`, `Esc×2`).
- **Best-Effort Background Bonus:** Opportunistic non-hijacking execution (`AXPress`, UIA `InvokePattern`, AT-SPI `Action`, browser CDP) where cleanly supported, falling back transparently to foreground control.
- **macOS 14+:** `ScreenCaptureKit` capture with approval-window exclusion, `AXUIElement` batched tree walker, `CGEventTap` `<5 ms` preemption, Keychain `SecretStore`.
- **Windows 10/11:** `WGC`/`DXGI` + HDR-to-SDR LUT, raw COM `IUIAutomation2` `CacheRequest`, Raw Input preemption, Credential Manager `SecretStore`.
- **Linux Wayland + X11:** `xdg-desktop-portal` ScreenCast + `PipeWire` DMA-BUF, `zbus` `AT-SPI2`, Secret Service (rejecting weak plaintext fallback).
- Live pre-JPEG password (+4 px) & vault blackout pipeline integrated into `CaptureDriver`.

---

## Milestone 2 — Voice Pipeline & Dual-Brain Execution Loop
- Local `cpal` capture + WebRTC AEC3 (`sonora-aec3`) + Silero VAD + Smart Turn + idle-reclaimable `sherpa-onnx` speculative STT worker.
- Cloud full-duplex Live WebSockets (`Gemini Live`, `OpenAI Realtime`, `Qwen Omni Realtime`) and `VoiceGuard` completion audio gate.
- Live HTTP/WS `reqwest` (`rustls-tls`) adapters for System-1 cloud/local deciders and zero-SDK BYOK/local Planner providers + opt-in sandboxed CLI bridges.
- Complete 3-Tier Grounding Funnel (T0 grammar/AX -> T1 A11y+OCR -> T2 System-1 `choice` -> T3 VLM / local VLA with 2× crop zoom and `Allow`/`Don't Allow` negation parity guard).

---

## Milestone 3 — Native Liquid Glass Dynamic Island HUD & Tauri v2 Replay/Workflows Studio
- Native click-through Liquid Glass HUD & Floating Dynamic Island backends (`tiny-skia` + `cosmic-text` / `wgpu` on AppKit `NSPanel`, Win32 `UpdateLayeredWindow`, Wayland `wlr-layer-shell`, X11 `XShape`) honoring the shared `ThemeSpec` and mandatory anti-spoofing marks.
- Capture-excluded native `symbiosis-approval` pill UI wired over peer-cred IPC to `symbiosis-broker`.
- Live Tauri v2 Studio wiring to loopback HTTP/WS API: Timeline/Frame Replay Console, Voice Workflows editor, Provider Studio, Decision Model calibrator, Appearance/Theme Engine sync, Voice diagnostics, and live Audit Log.

---

## Milestone 4 — Hardening, Red-Team Audit & Signed Releases
- Expanded adversarial red-team suite covering OWASP Agentic ASI01–10 (indirect prompt injection benchmarks, clickjacking/TOCTOU fuzzing, drive-by loopback fuzzing, supervisor crash-kill input recovery tests).
- Cross-OS benchmark suite measuring Tier 0–3 latency, preemption `<5 ms` p99, and memory footprint.
- Reproducible signed builds: macOS notarized `.dmg`, Windows Authenticode `.msi`/`.exe`, Linux AppImage / `.deb` / AUR package.

---

## Milestone 5 — Public v1.0 Release
- Stabilized `symbiosis-protocol` v1 wire schema and MCP tool contracts.
- Public documentation site, benchmark reports, contributor governance, and security disclosure PGP/advisory workflow.
