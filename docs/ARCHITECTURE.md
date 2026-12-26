# Symbiosis Engineering Architecture

## 1. Design Philosophy

Symbiosis is a cross-platform, voice-and-screen computer-use desktop agent built in **pure Rust (Edition 2024)** with native OS GPU/vector click-through HUD overlays and a **Tauri v2** Studio desktop console.

Every architectural boundary follows five principles:
1. **Foreground Voice-First Control (with Best-Effort Background Bonus):** Hands-free full-desktop foreground control (freely moving the mouse and typing across any app by voice) is the #1 primary control model on macOS, Windows, and Linux—never hobbled. Non-hijacking background execution (`AXPress`, UIA `InvokePattern`, AT-SPI `Action`, or browser CDP) is applied opportunistically as a best-effort bonus whenever cleanly supported, without ever gating foreground capability. Always-on `<5 ms` hardware preemption (`MotionRing`, `Esc×2`) lets the owner reclaim physical control instantaneously.
2. **Privilege Separation:** No single process holds both untrusted inference/UI state and human confirmation authority, nor can a broker crash leave keys or mouse buttons stuck down.
3. **Latency Budgeting:** Fast deterministic and System-1 pathways handle `>80%` of desktop perception, preemption, and target disambiguation without burning autoregressive output tokens.
4. **First-Class 3-OS Parity:** macOS 14+, Windows 10/11, and Linux (Wayland + X11) are implemented behind shared traits in `symbiosis-os`, never bolted on after the fact.
5. **Zero-Monolith Modularity:** Every crate has a single responsibility, explicit contracts via `symbiosis-protocol`, strict workspace lints, and independent unit + integration tests.

---

## 2. Multi-Process Privilege Separation

```mermaid
flowchart LR
    Sup["symbiosis-supervisor\n(Watchdog + Atomic InputLedger)"]
    Broker["symbiosis-broker\n(Policy, Dual-Brain Loop, OS Drivers, Loopback API)"]
    Approval["symbiosis-approval\n(Isolated Capture-Excluded Confirmation Pill)"]
    Desktop["apps/desktop\n(Tauri v2 Studio + Floating Island)"]
    Mcp["symbiosis-mcp / CLI\n(External Agent Bridge)"]

    Sup <-->|"Heartbeat + Held-Input Journal"| Broker
    Broker <-->|"Unix Socket (Linux/macOS) / Loopback TCP IPC (Windows) + ChallengeNonce"| Approval
    Desktop <-->|"127.0.0.1 HTTP/WS/SSE + LocalOriginGuard + Bearer"| Broker
    Mcp <-->|"stdio JSON-RPC 2.0"| Broker
```

### Process Responsibilities & Trust Boundaries

| Process | Trust Level | Responsibilities | Explicitly Denied |
| :--- | :--- | :--- | :--- |
| `symbiosis-broker` | High (execution & capture) | Orchestrates capture, A11y, System-1 `Decider`, `Planner`, `SafetyGate`, `ScopeGuard`, `CommitGuard`, audio pipeline, and loopback API. | Cannot mint `ReviewApproval` tokens without a verified challenge response from `symbiosis-approval`. |
| `symbiosis-approval` | Highest (human-consent root) | Broker-spawned native confirmation process. Enforces 350 ms arming dwell, scroll-to-read unlock, Enter/Space suppression, physical press-release (optional `F8` 2FA), and timeout-denial. Capture-excluded on macOS (`NSWindowSharingNone`) and Windows (`WDA_EXCLUDEFROMCAPTURE`); Linux Wayland/X11 capture exclusion is compositor-dependent and honestly reported as unavailable. | Runs no LLM, no webview, no network client, and no input injection. |
| `symbiosis-supervisor` | High (recovery root) | Supervises broker liveness and maintains an atomic `InputLedger` journal of held keys/buttons. On broker crash/hang, releases **only** Symbiosis-owned inputs without disturbing user-held keys. | Does not run inference or policy logic. |
| `apps/desktop` | Low (presentation UI) | Tauri v2 (React + TypeScript + Tailwind) **Liquid Glass** **Replay & Workflows Studio** + Floating Dynamic Island. Enforces strict CSP, split per-window capabilities (`studio.json`, `island.json`, `approval.json`), and never receives `approval_key_hex`. | Cannot bypass `SafetyGate`, cannot read `approval_key_hex`, cannot forge `ReviewApproval` or `ToctouSnapshot`, cannot invoke raw OS input APIs. |

---

## 3. IPC & Peer-Credential Authentication

### Broker <-> Approval IPC
- **Linux / macOS:** Unix domain socket (`0600` under `$XDG_RUNTIME_DIR/symbiosis/` or user runtime dir) with `symbiosis-broker` spawning `symbiosis-approval` directly so the ephemeral HMAC key is never exposed in `bridge.json`.
- **Windows:** Local authenticated loopback IPC (`--ipc-port`, strict `127.0.0.1` binding with ephemeral auth token + HMAC key; Named Pipe transport with `GetNamedPipeClientProcessId` is planned for a subsequent release).
- **Cryptographic Challenge Binding & Server-Side TOCTOU:** The broker sends an `ApprovalChallenge` carrying a 256-bit `ChallengeNonce`, action digest, target window/bounds, and pre-capture `FrameSignature`. The approval process returns an attestation bound to the exact nonce + elapsed dwell + physical input proof; `symbiosis-broker` captures a live server-side `ToctouSnapshot` via `DesktopDriver` and `ApprovalAuthority` verifies it before sealing `ReviewApproval`.

### Broker <-> Studio / External Clients
- Bound strictly to `127.0.0.1` (never `0.0.0.0`). `bridge.json` (`0600`) carries only loopback connection info + Bearer token (never `approval_key_hex`).
- Protected by `LocalOriginGuard` (validates `Host`, `Origin`, and `Sec-Fetch-Site` against browser drive-by CSRF, CSWSH, and DNS rebinding) and constant-time Bearer token comparison (`subtle::ConstantTimeEq`).
- MCP clients connect over **stdio JSON-RPC 2.0** (`symbiosis mcp`, `2026-07-28` / `2024-11-05` compat) with Observe-First single-use 30 s epoch tokens. (Streamable HTTP MCP is not exposed on the loopback API.)

---

## 4. Three-OS Native Driver Matrix

All OS-specific logic is isolated inside `crates/symbiosis-os` behind trait boundaries (`CaptureDriver`, `A11yDriver`, `InputDriver`, `PreemptionMonitor`, `SecretStore`) and `crates/symbiosis-overlay` (`OverlayBackend`):

| Subsystem | macOS 14+ | Windows 10/11 | Linux Wayland | Linux X11 |
| :--- | :--- | :--- | :--- | :--- |
| **Screen Capture** | `ScreenCaptureKit` (`SCStream`, exclude approval window) | `Windows.Graphics.Capture` / `DXGI` + HDR-to-SDR LUT | `xdg-desktop-portal` ScreenCast + `PipeWire` DMA-BUF | `MIT-SHM` / `XComposite` |
| **Accessibility** | `AXUIElement` batched attribute fetch | Raw COM `IUIAutomation2` with `IUIAutomationCacheRequest` | `zbus` `AT-SPI2` async cache | `zbus` `AT-SPI2` async cache |
| **Input Injection (Foreground Primary)** | `CGEventPostToPid` (tagged source ID) | Tagged `SendInput` (`dwExtraInfo` magic tag) | `zwlr_virtual_pointer` / `zwp_virtual_keyboard` + dynamic spare-keycode XKB Unicode; Portal `RemoteDesktop`/`libei` fallback | `XTest` |
| **Background Acting (Best-Effort Bonus)** | `AXPress` / browser CDP | UIA `InvokePattern` / browser CDP | `AT-SPI2` `Action` / browser CDP | `AT-SPI2` `Action` / browser CDP |
| **Hardware Preemption** | `CGEventTap` physical delta + `Esc×2` | Raw Input (`WM_INPUT`) excluding Symbiosis tag + `Esc×2` | `libinput`/portal physical motion + compositor `Esc×2` | `XInput2` raw motion excluding synthetic events |
| **Click-Through HUD** | AppKit `NSPanel` (`ignoresMouseEvents`, `NSWindowSharingNone` for approval) | Win32 `UpdateLayeredWindow` (`WS_EX_TRANSPARENT`, `WDA_EXCLUDEFROMCAPTURE` for approval) | `wlr-layer-shell` (`empty input region`; Linux capture exclusion unavailable in GTK3/Wayland) | `XShape` empty input mask (capture exclusion unavailable in GTK3/X11) |
| **Vector Render** | `tiny-skia` | `tiny-skia` | `tiny-skia` | `tiny-skia` |
| **Secret Store** | Keychain Services | Windows Credential Manager | `org.freedesktop.secrets` (hard-rejects unencrypted plaintext collection fallback) | `org.freedesktop.secrets` (hard-rejects unencrypted plaintext collection fallback) |

### Deterministic Perception Primitives in `symbiosis-os`
- **3-Frame Caret-Flicker Detector (`A->B->A`):** Suppresses blinking text cursors and subtle spinner noise before computing dirty rects or triggering costly vision calls.
- **`MotionRing` Takeover Detector:** Tracks rolling physical pointer displacement vs. synthetic broker coordinates; sustained human movement immediately preempts the agent in `<5 ms`.
- **`FakeDesktop` Test Harness:** In-memory deterministic implementation of `DesktopDriver` enabling fast, repeatable CI testing of the entire agent loop across all operating systems without a display server.

---

## 5. Voice & Audio Pipeline (`crates/symbiosis-audio`)

Symbiosis defaults to a **hybrid local-first** audio pipeline with optional cloud full-duplex Live WebSockets:

1. **Capture & AEC:** Linux PipeWire (`pw-record`) or `cpal` (`--features native-audio`) microphone stream -> pure-Rust **PBFDAF AEC** (`crates/symbiosis-audio/src/aec.rs`) echo cancellation.
2. **Turn Detection:** Pure-Rust **`SpeechBandVad`** energy/spectral-band voice activity & barge-in detector + triple-clap emergency stop.
3. **Local Offline STT:** Local **`whisper.cpp`** (`whisper-server` HTTP or `whisper-cli` subprocess) for `$0` offline CPU transcription.
4. **Optional Live Full-Duplex WS:** `Gemini Live`, `OpenAI Realtime`, `Qwen Omni Realtime`.
5. **`VoiceGuard` Completion Audio Gate:** Buffers assistant completion utterances ("Done!", "Sent!") while an action is executing or awaiting confirmation. If the action fails, is preempted, or is denied, buffered completion speech is dropped so the agent never falsely claims success aloud.

---

## 5.5 Liquid Glass Visual Language, Dynamic Island & Shared Theme Engine

Symbiosis pairs a minimal, ambient **Floating Dynamic Island** HUD with a full **Replay & Workflows Studio** in `apps/desktop`, unified by a **Liquid Glass** aesthetic (translucent frosted/refractive surfaces, crisp hairline borders, subtle depth/glow, fluid motion, generous whitespace):

- **Shared `ThemeSpec` Contract (`symbiosis-protocol` & `symbiosis-overlay`):** Defines `ThemeMode` (`Light`, `Dark`, `System`), curated presets (`ClearLiquid`, `ObsidianGlass`, `Aurora`, `Solar`, `Midnight`, `Custom`), custom accent/surface/text hex colors, and glass optical parameters (`surface_opacity`, `blur_radius_px`, `border_opacity`, `glow_intensity`).
- **Native Vector HUD Synchronization:** `HudScene` carries both `ThemeSpec` and `DynamicIslandState` (live waveform levels, active mode, voice/action status, preemption badge) alongside the mandatory anti-spoofing watermark so the native `tiny-skia` overlay mirrors the user's exact theme in real time.
- **Studio Appearance Engine (`apps/desktop`):** Maps `ThemeSpec` directly to reactive CSS custom properties (`--lg-accent`, `--lg-surface`, `--lg-blur`, `--lg-opacity`, `--lg-glow`) with live preset switching, color pickers, glass sliders, and an inline Dynamic Island preview.

---

## 6. End-to-End Latency Budget

| Stage | Target Budget | Mechanism |
| :--- | :--- | :--- |
| Hardware preemption (`MotionRing` / `Esc×2`) | `< 5 ms` | Direct OS raw input hook -> atomic cancel flag |
| Tier 0 grounding (local grammar + semantic AX recipe) | `< 1 ms` | In-process parser + cached AX tree |
| Tier 1 grounding (A11y + OS/ONNX OCR) | `< 5 ms` | `CacheRequest` / `AT-SPI2` + dirty-rect OCR |
| L0 `SafetyGate` + `ScopeGuard` + `CommitGuard` | `< 1 ms` | Pure Rust deterministic rules |
| Pre-JPEG password/vault blackout + `PrivacyRedactor` | `< 3 ms` | SIMD/scanline masking on dirty rects |
| Tier 2 System-1 `Decider` (local / cloud `0 output tokens`) | `15 – 120 ms` (hard cap `250 ms`) | Batched `noul`/`choice`/`score` with fail-closed timeout |
| Tier 3 VLM / local VLA fallback | `250 – 1,200 ms` | Only invoked when Tiers 0–2 cannot resolve with high confidence |
| Local offline STT transcript (`whisper.cpp`) | `140 – 600 ms` (model-dependent) | Local `whisper-server` / `whisper-cli` CPU decoder |
| Approval pill anti-clickjacking dwell | `>= 350 ms` (intentional safety floor) | Enforced inside `symbiosis-approval` + verified by `ApprovalAuthority` |

---

## 7. Zero-Monolith Modularity Rules

1. **One responsibility per crate:** Wire contracts (`symbiosis-protocol`) have zero runtime side effects; security invariants (`symbiosis-policy`) have zero network or OS dependencies; inference adapters (`symbiosis-decider`, `symbiosis-providers`) never execute desktop input.
2. **Small, focused modules:** Split distinct subsystems into cohesive files rather than growing multi-thousand-line god-files.
3. **Strict workspace lints:** `unsafe_code = "deny"` across the workspace (only explicitly scoped OS FFI submodules may opt in with `// SAFETY:` proofs), plus `clippy::pedantic` and `clippy::correctness`.
4. **Release Optimization Profile:** `lto = "fat"`, `strip = true`, `opt-level = "s"` globally for compact signed binaries, with `opt-level = 3` overrides on hot image/DSP/render crates (`symbiosis-os`, `symbiosis-overlay`, `symbiosis-audio`).
