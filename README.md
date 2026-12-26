# Symbiosis

[![CI](https://github.com/skdevelopment/symbiosis/actions/workflows/ci.yml/badge.svg)](https://github.com/skdevelopment/symbiosis/actions/workflows/ci.yml)
[![Release](https://github.com/skdevelopment/symbiosis/actions/workflows/release.yml/badge.svg)](https://github.com/skdevelopment/symbiosis/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust Edition 2024](https://img.shields.io/badge/rust-edition%202024%20(1.85%2B)-orange.svg)](Cargo.toml)

**Cross-platform, ultra-fast, security-hardened voice-and-screen computer-use desktop agent.**

Built in pure Rust (Edition 2024) with native GPU/vector **Liquid Glass** HUD & **Floating Dynamic Island** overlays and a **Tauri v2 Replay & Workflows Studio**, Symbiosis separates perception, System-1 decision gating, planning, grounding, execution, and human approval across hardened privilege boundaries—enforcing OWASP Agentic ASI01–10 invariants in the Rust type system rather than fragile prompt rules.

> **Foreground Voice-First + Best-Effort Background Bonus:** Hands-free foreground desktop control (freely moving the mouse and typing across your entire computer by voice) is the #1 primary control model on every OS, backed by always-on `<5 ms` hardware preemption (`MotionRing`, `Esc×2`). Non-hijacking background actions (`AXPress`, UIA `InvokePattern`, AT-SPI `Action`) act as a best-effort bonus whenever cleanly supported—never a blocker for foreground control.

> Dual-licensed under **MIT OR Apache-2.0**.

---

## Why Symbiosis?

- **Microsecond Deterministic L0 Guardrails:** `SafetyGate`, `PrivacyRedactor`, `SensitiveSiteGuard` (92 curated domains), and `RecursiveShareAnalyzer` all run in **`< 10 µs` p95** in release builds and are ReDoS-immune (`< 0.6 ms` on 16 KB adversarial Unicode/shell payloads—see [docs/BENCHMARKS.md](docs/BENCHMARKS.md)).
- **Compile-Time Unforgeable Human Approval:** `ReviewApproval` has a private constructor proven by a `compile_fail` doctest in CI—neither the LLM planner, MCP callers, nor the Studio UI can forge confirmation for payments, deletes, sends, or shell commands.
- **System-1 Decision Gating (`max_tokens = 1` logprobs / 0-token custom endpoints):** Defaults to **Gemini 2.5 Flash-Lite logprobs** in the cloud and **local Ollama / llama.cpp logprobs** offline, with optional opt-in custom decision URLs, forward+reversed positional bias cancellation (`+0.86 µs` local overhead), and a strict `250 ms` fail-closed escalation ceiling.
- **Cryptographic Ed25519 Signed Updates:** Pure-Rust `SignedUpdateVerifier` (`ed25519-dalek` `verify_strict` + SHA-256) with fail-closed pinned keys, strict SemVer monotonicity (no downgrade attacks), exact byte-size checks, and zero-zip-slip path validation—zero unverified `curl | sh`. Tagged `v*.*.*` releases fail closed if `SYMBIOSIS_RELEASE_SIGNING_KEY` is missing.
- **Bring Any Model—Existing Accounts, Cloud BYOK, or 100% Local:** Zero-API-key signed-in accounts (`agy` Antigravity, `codex`, `acp`, opt-in `claude`), direct pooled HTTP/WS BYOK (OpenAI, Anthropic, Gemini, OpenRouter ZDR, DeepSeek, Groq, Cerebras, Qwen), and 100% offline local runtimes (Ollama, LM Studio, vLLM, SGLang, llama.cpp, MLX).

---

## Architecture Overview

```mermaid
flowchart TB
    User["User (Voice / Mouse / Escx2 Preemption)"]
    Studio["apps/desktop (Tauri v2 Studio + Floating Island)"]
    MCP["External Agents (MCP stdio JSON-RPC 2.0)"]

    subgraph Processes["Privilege-Separated Native Processes"]
        Supervisor["symbiosis-supervisor\nWatchdog + Atomic InputLedger"]
        Broker["symbiosis-broker\nCore Daemon, Policy, Dual-Brain Loop, Loopback API"]
        Approval["symbiosis-approval\nIsolated Native Confirmation Pill"]
    end

    subgraph Inference["5-Role Pluggable Inference"]
        Speech["Speech\nPure-Rust PBFDAF AEC + SpeechBandVad + Triple-Clap + whisper.cpp / Live WS"]
        Decider["System-1 Decider\nGemini 2.5 Flash-Lite Logprobs + Local Ollama Fallback (Custom URLs Opt-In)"]
        Planner["Planner & Verifier\nExisting CLI Accounts (agy/codex/acp) / BYOK / Local"]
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

---

## 3-OS Feature & Maturity Matrix

We document platform maturity honestly—distinguishing what is implemented and verified in CI today from OS-hosted hardware/compositor features that require a live desktop session.

| Capability | Linux (Wayland + X11) | macOS 14+ | Windows 10/11 | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Security Core (`symbiosis-policy`)** — L0 `SafetyGate`, sealed `ReviewApproval`, `PrivacyRedactor`, `SensitiveSiteGuard` (92 domains), `RecursiveShareAnalyzer`, `SignedUpdateVerifier` | Full | Full | Full | **Live & CI-Verified** |
| **System-1 Deciders (`symbiosis-decider`)** — Gemini 2.5 Flash-Lite logprobs (cloud default), Ollama/llama.cpp logprobs (local fallback), opt-in custom decision endpoints, `BiasCancelingDecider`, `FailClosedDecider` | Full | Full | Full | **Live & CI-Verified** |
| **Planner / Verifier & VLA Grounders (`symbiosis-providers`)** — Existing CLI accounts (`agy`, `codex`, `acp`, opt-in `claude`), 14+ BYOK/local profiles, streaming SSE, `DualModeKvRouter`, `DexterVlaClient`, `EnsembleGrounder` | Full | Full | Full | **Live & CI-Verified** |
| **Loopback API, `LocalOriginGuard` & Stdio MCP (`symbiosis-api`, `symbiosis-mcp`, `symbiosis-cli`)** | Full | Full | Full | **Live & CI-Verified** |
| **Voice DSP & Live WS (`symbiosis-audio`)** — Pure-Rust PBFDAF AEC, `SpeechBandVad`, Barge-In, Triple-Clap stop, `whisper.cpp` (`whisper-server`/`whisper-cli`), Gemini/OpenAI/Qwen Live WS, `VoiceGuard` | Full (PipeWire / `cpal`) | Full (`cpal` via `--features native-audio`) | Full (`cpal` via `--features native-audio`) | **Live (DSP/WS) · Native Mic Capture** |
| **Desktop Capture, A11y & Input Drivers (`symbiosis-os`)** | `wlr-screencopy`/Portal, `zbus` AT-SPI2, `zwlr_virtual_*` / XTest | CoreGraphics, `AXUIElement`, `CGEventPost` | DXGI/GDI, `IUIAutomation2`, tagged `SendInput` | **Implemented · Host-Session Preview** |
| **Native Click-Through Liquid Glass HUD & Approval Pill (`symbiosis-overlay`, `symbiosis-approval`)** | `wlr-layer-shell` / `XShape` + `tiny-skia` *(Linux capture exclusion unavailable on GTK3/Wayland)* | AppKit `NSPanel` (`NSWindowSharingNone`) + `tiny-skia` | Win32 `UpdateLayeredWindow` (`WDA_EXCLUDEFROMCAPTURE`) + `tiny-skia` | **Implemented · Host-Session Preview** |
| **Tauri v2 Replay & Workflows Studio (`apps/desktop`)** — Replay Console, Workflows, Accounts/Providers, Safety (`Hands-Free Auto`), Theme Studio, Vitest + Tauri Rust CI | `.AppImage` / `.deb` (bundled sidecars) | `.dmg` (arm64 + x86_64, bundled sidecars) | `.msi` / NSIS `.exe` (bundled sidecars) | **Live UI · 3-OS CI & Release Pipeline** |
| **Crash-Recovery Supervisor (`symbiosis-supervisor`)** — Atomic `InputLedger` held-key release on crash | `libc` PID watch | `libc` PID watch | Win32 process watch | **Live & CI-Verified** |

---

## System-1 Decision Models & 5-Role Provider Matrix

| Role | Supported Backends |
| :--- | :--- |
| **Speech** | Pure-Rust local DSP (`PBFDAF AEC` + `SpeechBandVad` + barge-in + triple-clap stop + `whisper.cpp` `whisper-server`/`whisper-cli` STT, PipeWire / optional `cpal` mic capture) · Full-duplex Live WS (`Gemini Live`, `OpenAI Realtime`, `Qwen Omni Realtime`) · `VoiceGuard` completion audio gate |
| **Decider (System-1)** | Default cloud: **Gemini 2.5 Flash-Lite logprobs** · Default offline fallback: **Ollama / llama.cpp first-token logprobs** · Opt-in custom decision URLs (`Gemini Decision 2`, `OpenAI Decisions`, `TypeSafe Jev`, `Liquid d1.3`, `Cloudflare Clef`) · Forward+reversed `BiasCancelingDecider` + `250 ms` `FailClosedDecider` |
| **Planner / Verifier** | Zero-API-key signed-in accounts (`agy` Antigravity, `codex`, `acp`, opt-in `claude`) · Zero-SDK pooled HTTP/WS BYOK (`OpenAI`, `Anthropic`, `Gemini`, `OpenRouter ZDR`, `DeepSeek`, `Groq`, `Cerebras`, `Qwen`) · Local (`Ollama`, `LM Studio`, `vLLM`, `SGLang`, `llama.cpp`, `MLX`) |
| **Grounder** | Tier 0 `<1 ms` local grammar + semantic AX recipes → Tier 1 `<5 ms` A11y + OCR → Tier 2 System-1 `choice` → Tier 3 VLM / local VLA (`Dexter-1 0.8B`, `Holo-3.1-0.8B`, `Deixis`, `UI-TARS`) with 2× fovea crop zoom & `LabelContradictionGuard` |

---

## Liquid Glass Studio & Floating Dynamic Island

- **Floating Dynamic Island HUD:** Minimal translucent Liquid Glass pill with live acoustic waveform, real-time voice/action status, mandatory anti-spoofing mark, and instant preemption indicator (`Esc×2 <5ms`).
- **Replay & Workflows Studio (`apps/desktop`):** Tauri v2 desktop console with 6-stage Timeline/Frame Replay, reusable Voice Workflows, Providers & Decision Models, Voice & Audio diagnostics, Safety & Audit Log, MCP/API status, and live Appearance/Theme Studio.
- **Shared Theme Engine (`ThemeSpec`):** Unified Rust + CSS token engine synchronizing light/dark/system modes, 5 curated Liquid Glass presets (*Clear Liquid*, *Obsidian Glass*, *Aurora*, *Solar*, *Midnight*), and lossless JSON import/export across the Studio and native HUD.

---

## OWASP Agentic ASI01–10 Security Guarantees

| Threat | Symbiosis Structural Defense |
| :--- | :--- |
| **ASI01 Goal Hijack** | `ScopeGuard` parsed strictly from `Origin::User` before screen/OCR text enters context + `PromptInjectionDetector` heuristic + System-1 fusion |
| **ASI02 Tool Misuse** | Deterministic L0 `SafetyGate` with NFKC, Cyrillic/Greek homoglyph, zero-width/bidi, `$IFS`/quote deobfuscation & 9-language lexicons (EN/ZH/ES/FR/DE/RU/TR/JA/VI) |
| **ASI03 Privilege Abuse** | Privilege-separated processes (`broker`, `approval`, `supervisor`), peer-cred IPC, OS Keychain/CredMan/Secret Service, stripped-env `CliBridgeSandboxSpec` |
| **ASI04 Supply Chain** | Zero-SDK Rust workspace (`unsafe_code = "deny"`), pure-Rust Ed25519 `SignedUpdateVerifier` (fail-closed pinned keys, strict SemVer monotonicity, SHA-256, zero zip-slip) |
| **ASI05 Code Execution** | Obfuscated Unix/Windows/Python/macOS disk-destructor blocking + dangerous URI scheme blocking + CLI bridge kill-on-tool-attempt |
| **ASI06 Memory Poisoning** | `MemoryProvenanceGate` allowing `Origin::User`-only persistent writes (blocks `Screen`, `Model`, `UntrustedTool`) |
| **ASI07 Insecure Inter-Agent** | `LocalOriginGuard` (blocks CSRF/CSWSH/DNS rebinding), constant-time `subtle` Bearer auth, MCP Observe-First 30 s single-use epoch tokens |
| **ASI08 Cascading Failures** | Stateful `CommitGuard` anti-double-submit, `250 ms` `FailClosedDecider`, `symbiosis-supervisor` atomic `InputLedger` crash key-release |
| **ASI09 Trust Exploitation** | Isolated native `symbiosis-approval` pill (`>=350 ms` dwell, scroll-to-read, Enter/Space blocked, physical press-release, no timeout auto-approve, server-side live TOCTOU `<=2%` diff; capture-excluded on macOS/Windows, honestly flagged as unavailable on Linux GTK3/Wayland), `RecursiveShareAnalyzer`, hidden-Unicode escaping |
| **ASI10 Rogue Agents** | `<5 ms` hardware preemption (`MotionRing`, `Esc×2`, triple-clap), 92-domain `SensitiveSiteGuard` blackout, compile-time sealed `ReviewApproval` |

See [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) and our automated red-team & benchmark suites (`crates/symbiosis-policy/tests/owasp_redteam_suite.rs`, `crates/symbiosis-policy/tests/perf_and_redos_suite.rs`).

---

## Quickstart

### Prerequisites
- **Rust** stable toolchain `1.85+` (Edition 2024) with `rustfmt` and `clippy`
- **Node.js** `20+` (for `apps/desktop` Tauri v2 frontend)

### 1. Run Diagnostics & Deterministic Dry Run

```bash
cargo run -p symbiosis-cli -- doctor --json
cargo run -p symbiosis-cli -- run "scroll down" --fake-desktop --dry-run
```

### 2. Start the Loopback Broker & Tauri v2 Studio

```bash
# Terminal 1 — Broker + loopback API + 0600 bridge.json
cargo run -p symbiosis-cli -- up --fake-desktop

# Terminal 2 — Native Tauri v2 Liquid Glass Studio (auto-discovers 0600 bridge.json)
cd apps/desktop
npm ci
npm run test
npm run tauri:dev

# (Optional) Browser-only preview without Tauri runtime:
# VITE_BROKER_URL=http://127.0.0.1:47777 VITE_BROKER_TOKEN=<token> npm run dev
```

### 3. Connect Over MCP (`symbiosis mcp`)

```bash
cargo run -p symbiosis-cli -- mcp --fake-desktop
```

See [docs/GETTING-STARTED.md](docs/GETTING-STARTED.md) for copy-paste MCP configs (Claude Code, Codex, Cursor, OpenCode, Antigravity), BYOK cloud setup, and 100% local Ollama setup.

### 4. Verify the Full Workspace

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --doc
```

---

## Documentation

- [Getting Started (BYOK, Local Ollama, CLI Bridges & MCP)](docs/GETTING-STARTED.md)
- [Installation, Checksum/Ed25519 Verification & Packaging](docs/INSTALL.md)
- [Benchmarks, ReDoS Immunity & Security Ablation](docs/BENCHMARKS.md)
- [Security Model (OWASP Agentic ASI01–10)](docs/SECURITY-MODEL.md)
- [Architecture Specification](docs/ARCHITECTURE.md)
- [System-1 Decision Models](docs/DECISION-MODELS.md)
- [Roadmap](docs/ROADMAP.md)
- [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
