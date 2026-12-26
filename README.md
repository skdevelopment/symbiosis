# Symbiosis

**Cross-platform, ultra-fast, security-hardened voice-and-screen computer-use desktop agent.**

Built in pure Rust (Edition 2024) with native GPU/vector **Liquid Glass** HUD & **Floating Dynamic Island** overlays and a **Tauri v2 Replay & Workflows Studio**, Symbiosis separates perception, System-1 decision gating, planning, grounding, execution, and human approval across hardened privilege boundaries.

> **Foreground Voice-First + Best-Effort Background Bonus:** Hands-free foreground desktop control (freely moving the mouse and typing across your entire computer by voice) is the #1 primary control model on every OS, backed by always-on `<5 ms` hardware preemption (`MotionRing`, `Esc×2`). Non-hijacking background actions (`AXPress`, UIA `InvokePattern`, AT-SPI `Action`, browser CDP) act as a best-effort bonus whenever cleanly supported—never a blocker for foreground control.

> Dual-licensed under **MIT OR Apache-2.0**.

---

## Architecture Overview

```mermaid
flowchart TB
    User["User (Voice / Mouse / Escx2 Preemption)"]
    Studio["apps/desktop (Tauri v2 Studio + Floating Island)"]
    MCP["External Agents (MCP stdio / Loopback HTTP)"]

    subgraph Processes["Privilege-Separated Native Processes"]
        Supervisor["symbiosis-supervisor\nWatchdog + Atomic InputLedger"]
        Broker["symbiosis-broker\nCore Daemon, Policy, Dual-Brain Loop, Loopback API"]
        Approval["symbiosis-approval\nCapture-Excluded Confirmation Pill"]
    end

    subgraph Inference["5-Role Pluggable Inference"]
        Speech["Speech\ncpal + AEC3 + Silero VAD + sherpa-onnx / Live WS"]
        Decider["System-1 Decider (0 output tokens)\nGemini Decision 2 / OpenAI Decisions / Jev / Local Logprobs"]
        Planner["Planner & Verifier\nZero-SDK BYOK / Local / Sandboxed CLI Bridge"]
        Grounder["3-Tier Grounding Funnel\nT0 Grammar -> T1 A11y+OCR -> T2 Decider -> T3 VLM/VLA"]
    end

    subgraph OS["First-Class 3-OS Native Drivers"]
        Mac["macOS 14+\nSCK · AXUIElement · CGEventPostToPid · NSPanel"]
        Win["Windows 10/11\nWGC/DXGI · IUIAutomation2 · SendInput · LayeredWindow"]
        Lin["Linux Wayland + X11\nPortal/PipeWire · AT-SPI2 · virtual-input/libei · wlr-layer-shell"]
    end

    User --> Speech
    User -. "<5ms Hardware Preemption" .-> Broker
    User --> Approval
    Studio <-->|"127.0.0.1 + LocalOriginGuard + Bearer"| Broker
    MCP <-->|"Observe-First Epoch Tokens"| Broker
    Supervisor <-->|"Heartbeat + Held-Input Journal"| Broker
    Broker <-->|"Peer-Cred IPC + ChallengeNonce"| Approval
    Broker --> Decider
    Broker --> Planner
    Broker --> Grounder
    Broker --> OS
```

## Platform & Driver Matrix

| Capability | macOS 14+ | Windows 10/11 | Linux Wayland | Linux X11 |
| :--- | :--- | :--- | :--- | :--- |
| **Screen Capture** | `ScreenCaptureKit` | `WGC` / `DXGI` + HDR LUT | `xdg-desktop-portal` + `PipeWire` DMA-BUF | `MIT-SHM` / `XComposite` |
| **Accessibility** | `AXUIElement` | Raw COM `IUIAutomation2` (`CacheRequest`) | `zbus` `AT-SPI2` | `zbus` `AT-SPI2` |
| **Input Injection (Primary Foreground + Background Bonus)** | `CGEventPostToPid` (+ best-effort `AXPress`) | Tagged `SendInput` (+ best-effort UIA `InvokePattern`) | `zwlr_virtual_pointer` / `zwp_virtual_keyboard` + Portal `RemoteDesktop`/`libei` (+ best-effort AT-SPI `Action`) | `XTest` (+ best-effort AT-SPI `Action`) |
| **Click-Through Liquid Glass HUD & Dynamic Island** | AppKit `NSPanel` | Win32 `UpdateLayeredWindow` | `wlr-layer-shell` | `XShape` |
| **Secret Storage** | Keychain | Credential Manager | Secret Service (no weak plaintext fallback) | Secret Service (no weak plaintext fallback) |

## 5-Role Pluggable Inference & Providers

| Role | Supported Backends |
| :--- | :--- |
| **Speech** | Hybrid local default (`cpal` + WebRTC AEC3 `sonora-aec3` + Silero VAD + Smart Turn + speculative `sherpa-onnx` STT) · Optional full-duplex Live WS (`Gemini Live`, `OpenAI Realtime`, `Qwen Omni Realtime`) · `VoiceGuard` completion audio gate |
| **Decider (System-1)** | Cloud Decision APIs (`Gemini Decision 2`, `OpenAI Decisions` `gpt-6-luna`, `Liquid d1.3`, `TypeSafe Jev`, `Cloudflare Clef`) · Local (`Nemotron 3.5 Decision 8B`, `VLX-Decide-2B`, universal `Ollama`/`llama.cpp` first-token logprobs) · Forward+reversed bias cancellation + 250 ms fail-closed escalation |
| **Planner / Verifier** | Zero-SDK pooled HTTP/WS BYOK (`OpenAI`, `Anthropic`, `Gemini`, `OpenRouter ZDR`, `DeepSeek`, `Groq`, `Cerebras`, `Qwen`) · Local (`Ollama`, `LM Studio`, `vLLM`, `SGLang`, `llama.cpp`, `MLX`) · Opt-in sandboxed CLI bridges (`codex app-server`, `acp`) |
| **Grounder** | Tier 0 `<1 ms` local grammar + semantic AX recipes → Tier 1 `<5 ms` A11y + OS/ONNX OCR → Tier 2 System-1 `choice` → Tier 3 VLM / local VLA (`Dexter-1 0.8B`, `Holo-3.1-0.8B`, `Deixis`, `UI-TARS`) with 2× crop zoom |

## Liquid Glass UI, Dynamic Island & Full Theme Engine

- **Floating Dynamic Island HUD:** Minimal, super-clean translucent Liquid Glass pill featuring a live acoustic waveform, real-time voice/action status, and instant preemption indicator (`Esc×2 <5ms`).
- **Replay & Workflows Studio (`apps/desktop`):** Full Tauri v2 desktop console with Timeline/Frame Replay, reusable Voice Workflows, Providers & Decision Models, Voice & Audio, Safety & Audit Log, MCP/API, and Appearance/Theme Studio.
- **Shared Theme Engine (`ThemeSpec`):** Unified Rust + CSS token engine synchronizing light/dark/system modes, curated Liquid Glass presets (*Clear Liquid*, *Obsidian Glass*, *Aurora*, *Solar*, *Midnight*), and custom accent/surface/opacity/blur sliders across both the Studio and the native GPU HUD/Dynamic Island.

## Security Highlights

- **Compile-Time Sealed Approvals:** `ReviewApproval` in `symbiosis-policy` has a private constructor backed by a `compile_fail` doctest—neither MCP tools, the LLM planner, nor the Studio UI can forge an approval token.
- **Privilege-Separated Confirmation Pill:** `symbiosis-approval` runs in a capture-excluded window with 350 ms anti-clickjacking dwell, scroll-to-read unlock, Enter/Space suppression, physical press-release (optional `F8` 2FA), **no auto-approve on timeout**, and TOCTOU (`>2%` pixel / window / bounds) re-verification.
- **OWASP Agentic ASI01–10 Hardening:** User-only `ScopeGuard`, pre-JPEG password/vault blackout (+4 px), `PrivacyRedactor` (Luhn card, IBAN, JWT/API/PEM secrets) with `zeroize`, `Origin::User`-only memory provenance, stateful `CommitGuard` anti-double-submit, `<5 ms` hardware preemption (`MotionRing`, `Esc×2`), and `LocalOriginGuard` against CSRF/CSWSH/DNS rebinding.
- **Crash-Safe Input Recovery:** `symbiosis-supervisor` holds an atomic `InputLedger` journal and releases only Symbiosis-owned keys and mouse buttons if the broker crashes.

See [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DECISION-MODELS.md](docs/DECISION-MODELS.md), and [docs/ROADMAP.md](docs/ROADMAP.md) for full specifications.

## Quickstart

### Prerequisites
- **Rust** stable toolchain (1.85+ for Edition 2024) with `rustfmt` and `clippy`
- **Node.js** 20+ (for `apps/desktop` Tauri v2 frontend)

### Build & Test the Core Rust Workspace

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --doc
```

### Run CLI Diagnostics

```bash
cargo run -p symbiosis-cli -- doctor --json
cargo run -p symbiosis-cli -- status --json
```

### Build the Tauri v2 Studio Frontend

```bash
cd apps/desktop
npm install
npm run typecheck
npm run build
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
