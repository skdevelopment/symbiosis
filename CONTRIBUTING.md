# Contributing to Symbiosis

Thank you for contributing to Symbiosis! Contributions are dual-licensed under **MIT OR Apache-2.0**.

## Workspace Crate Map

| Crate | Purpose |
| :--- | :--- |
| `crates/symbiosis-protocol` | Versioned wire types (`Mode`, `Action`, `TargetRef`, `ControlNode`, `FrameSignature`, `ObserveToken`, `ApprovalChallenge`, `SessionEvent`). |
| `crates/symbiosis-policy` | Security core: sealed `ReviewApproval`, L0 `SafetyGate`, `ScopeGuard`, `PrivacyRedactor`, `CommitGuard`, `MemoryProvenanceGate`. |
| `crates/symbiosis-decider` | System-1 `Decider` trait (`noul`/`choice`/`score`), `BiasCancelingDecider`, `FailClosedDecider`, `LocalDecider`, cloud/local wire codecs. |
| `crates/symbiosis-providers` | `PlannerProvider` trait, zero-SDK BYOK/local catalog, and `CliBridgeSandboxSpec`. |
| `crates/symbiosis-os` | Cross-OS traits (`DesktopDriver`, `CaptureDriver`, `A11yDriver`, `InputDriver`, `PreemptionMonitor`, `SecretStore`), OS submodules (`macos`, `windows`, `linux/{wayland,x11}`), caret-flicker detector, `MotionRing`, and `FakeDesktop`. |
| `crates/symbiosis-overlay` | Native click-through HUD scene primitives, mandatory anti-spoofing mark invariant, and `OverlayBackend` trait. |
| `crates/symbiosis-audio` | Audio pipeline traits (`AudioCapture`, `EchoCanceller`, `Vad`, `SttEngine`, `RealtimeTransport`) and `VoiceGuard`. |
| `crates/symbiosis-api` | `LocalOriginGuard` (CSRF/CSWSH/DNS-rebinding defense), constant-time Bearer auth, and loopback HTTP/WS router. |
| `crates/symbiosis-mcp` | Stdio JSON-RPC 2.0 MCP server (`2026-07-28` / `2024-11-05`) with Observe-First single-use epoch tokens. |
| `crates/symbiosis-approval` | Isolated confirmation pill binary & tamper-proof approval state machine. |
| `crates/symbiosis-supervisor` | Crash watchdog binary with atomic `InputLedger` held-input journal. |
| `crates/symbiosis-broker` | Core broker daemon wiring policy, decider, providers, OS drivers, loopback API, and IPC. |
| `crates/symbiosis-cli` | `symbiosis` CLI (`up`, `run`, `accounts`, `config`, `connect`, `doctor`, `status`, `mcp`, `serve`, `version`, `--json`). |
| `apps/desktop` | Tauri v2 + React + TypeScript + Tailwind Studio console, Floating Dynamic Island, and per-window capability-locked shell. |

## Cross-OS Development Setup

### Common Requirements
- Rust stable (`>= 1.85`, Edition 2024) with `rustfmt` and `clippy`
- Node.js `>= 20` and `npm`

### macOS 14+
- Xcode Command Line Tools (`xcode-select --install`)
- Grant **Screen Recording** and **Accessibility** permissions when testing native drivers.

### Windows 10/11
- Visual Studio Build Tools with C++ desktop workload and Windows SDK (for `WGC`/`DXGI`/`IUIAutomation2` and Tauri WebView2).

### Linux (Wayland + X11 First-Class)
- Core Rust workspace builds cleanly without GUI/WebKit packages.
- For full Tauri v2 native builds (`apps/desktop/src-tauri`): install `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `pkg-config`, and `pipewire`/`dbus` development headers for native capture/AT-SPI2 drivers.

## Modularity & Code Quality Rules

- Keep crates focused and small; avoid monolithic god-files.
- `unsafe_code` is denied workspace-wide except in explicitly justified OS FFI submodules.
- Every PR must pass:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --doc
```

And for the desktop app (both frontend and Tauri Rust shell):

```bash
cd apps/desktop
npm ci
npm run typecheck
npm run test
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

## Licensing of Contributions

Unless explicitly stated otherwise, any contribution intentionally submitted for inclusion in Symbiosis is dual-licensed under **MIT OR Apache-2.0** without additional terms.
