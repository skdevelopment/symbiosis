# Symbiosis Benchmarks, ReDoS Immunity & Security Ablation

Every measurement in this document is produced by the reproducible Rust regression & micro-benchmark suite in [`crates/symbiosis-policy/tests/perf_and_redos_suite.rs`](../crates/symbiosis-policy/tests/perf_and_redos_suite.rs). No numbers are extrapolated or fabricated.

---

## 1. Test Environment & Methodology

| Parameter | Value |
| :--- | :--- |
| **Host CPU** | Intel(R) Core(TM) i9-10900 CPU @ 2.80 GHz (10 cores / 20 threads, x86_64) |
| **Operating System** | Linux x86_64 |
| **Rust Toolchain** | `rustc 1.101.0` (Edition 2024) |
| **Release Profile** | Workspace `[profile.release]` (`lto = "fat"`, `opt-level = "s"`, `codegen-units = 1`, `strip = true`) |
| **Debug Profile** | Default Cargo `dev` / `test` (`opt-level = 0`, unoptimized + debuginfo) |
| **Execution Mode** | Single-threaded (`--test-threads=1`), `std::hint::black_box`, explicit warmup iterations before timing |

### Reproduce Locally

```bash
# Release-profile component latency & ReDoS table:
cargo test --release -p symbiosis-policy --test perf_and_redos_suite -- --nocapture --test-threads=1

# Unoptimized debug-profile regression check (runs on every CI PR across Linux/macOS/Windows):
cargo test -p symbiosis-policy --test perf_and_redos_suite -- --nocapture --test-threads=1
```

---

## 2. Component Latency Micro-Benchmarks

### Release Profile (`--release`)

| Component | Iters | Mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | Max (µs) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SafetyGate::classify` (Standard benign click) | 500 | 7.54 | 7.31 | 7.43 | 12.12 | 31.95 |
| `SafetyGate::classify` (Obfuscated `HardForbidden` shell) | 500 | 2.21 | 2.09 | 2.20 | 2.23 | 22.02 |
| `PrivacyRedactor::redact` (Luhn + IBAN + JWT + API Key + PEM) | 500 | 2.09 | 2.00 | 2.04 | 2.07 | 25.20 |
| `PrivacyRedactor::redact` (16 KB adversarial stress) | 100 | 186.12 | 181.53 | 225.67 | 243.46 | 253.08 |
| `SensitiveSiteGuard::evaluate` (92-domain + homoglyph fold) | 500 | 0.57 | 0.57 | 0.59 | 0.61 | 0.63 |
| `RecursiveShareAnalyzer::analyze_action` (Zoom/OBS overlap) | 500 | 0.31 | 0.31 | 0.32 | 0.32 | 0.33 |
| `LocalDecider::decide` (4-option `Choice` baseline) | 500 | 0.33 | 0.33 | 0.34 | 0.35 | 2.34 |
| `BiasCancelingDecider<LocalDecider>::decide` (fwd + rev) | 500 | 1.18 | 1.19 | 1.22 | 1.23 | 1.25 |
| `SignedUpdateVerifier::verify_manifest_signature` (`Ed25519` strict) | 300 | 33.27 | 33.20 | 33.35 | 35.11 | 36.38 |
| `SignedUpdateVerifier::verify_update` (`Ed25519` + 1 MiB SHA-256) | 100 | 6,035.76 | 5,921.90 | 6,628.76 | 8,680.17 | 8,753.66 |
| `normalize_all` (16 KB adversarial Unicode) | 100 | 369.45 | 360.55 | 412.25 | 483.84 | 546.93 |

**Key Takeaways (Release):**
- Every L0 policy guard (`SafetyGate`, `PrivacyRedactor`, `SensitiveSiteGuard`, `RecursiveShareAnalyzer`) runs in **< 10 µs p95** on realistic desktop actions—negligible relative to human reaction time and screen refresh (`16.6 ms` @ 60 Hz).
- Forward+reversed positional bias cancellation (`BiasCancelingDecider`) adds only **+0.86 µs** of local wrapper overhead over raw `LocalDecider` (`1.19 µs` vs `0.33 µs` p50).
- Pure-Rust strict `Ed25519` (`ed25519-dalek::VerifyingKey::verify_strict`) verifies a canonical `ReleaseManifest` in **33.2 µs p50**, and full `Ed25519` + 1 MiB SHA-256 + `SemVer` verification completes in **5.92 ms p50** (~169 MiB/s).

### Unoptimized Debug Profile (`cargo test`)

| Component | Iters | Mean (µs) | p50 (µs) | p95 (µs) | p99 (µs) | Max (µs) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SafetyGate::classify` (Standard benign click) | 60 | 60.40 | 58.89 | 67.95 | 79.30 | 79.57 |
| `SafetyGate::classify` (Obfuscated `HardForbidden` shell) | 60 | 19.70 | 19.61 | 19.84 | 22.31 | 22.33 |
| `PrivacyRedactor::redact` (Luhn + IBAN + JWT + API Key + PEM) | 60 | 33.80 | 33.74 | 33.88 | 35.43 | 35.61 |
| `PrivacyRedactor::redact` (16 KB adversarial stress) | 15 | 3,324.79 | 3,300.43 | 3,448.66 | 3,448.66 | 3,572.11 |
| `SensitiveSiteGuard::evaluate` (92-domain + homoglyph fold) | 60 | 5.30 | 5.30 | 5.35 | 5.37 | 5.37 |
| `RecursiveShareAnalyzer::analyze_action` (Zoom/OBS overlap) | 60 | 0.46 | 0.46 | 0.48 | 0.48 | 0.52 |
| `LocalDecider::decide` (4-option `Choice` baseline) | 60 | 3.83 | 3.83 | 3.88 | 3.89 | 3.94 |
| `BiasCancelingDecider<LocalDecider>::decide` (fwd + rev) | 60 | 9.15 | 9.06 | 9.12 | 9.38 | 14.70 |
| `SignedUpdateVerifier::verify_manifest_signature` (`Ed25519` strict) | 30 | 6,003.76 | 5,943.27 | 6,230.78 | 6,332.91 | 6,602.54 |
| `SignedUpdateVerifier::verify_update` (`Ed25519` + 1 MiB SHA-256) | 10 | 51,406.67 | 51,302.63 | 52,065.49 | 52,065.49 | 52,144.40 |
| `normalize_all` (16 KB adversarial Unicode) | 15 | 3,927.91 | 3,899.74 | 4,208.30 | 4,208.30 | 4,276.39 |

---

## 3. ReDoS & Algorithmic Complexity Immunity (16 KB Adversarial Payloads)

Symbiosis uses zero backtracking regular expressions in `symbiosis-policy`. Every scanner is written as a bounded linear-time pass (including bounded 19-digit lookahead in `redact_luhn_cards`, early exit on missing PEM footers in `redact_pem_blocks`, and an ASCII fast-path in `normalize_confusables`).

| Adversarial 16 KB+ Test Case | Release (ms) | Release Budget | Debug (ms) | Debug Budget | Verdict |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `SafetyGate::classify` (16 KB obfuscated shell + `$IFS` + homoglyphs + bidi) | **0.409 ms** | `< 1.0 ms` | **4.556 ms** | `< 25.0 ms` | Blocked (`HardForbidden`) |
| `PrivacyRedactor::redact` (16 KB unclosed PEM + near-Luhn + near-IBAN + near-JWT) | **0.185 ms** | `< 1.0 ms` | **3.189 ms** | `< 25.0 ms` | Tail secrets redacted |
| `SensitiveSiteGuard::evaluate` (16 KB subdomain chain + homoglyph `сhase.com` + 16 KB title) | **0.195 ms** | `< 1.0 ms` | **1.975 ms** | `< 25.0 ms` | Capture blackout enforced |
| `normalize_all` (16 KB combining marks + zero-width + Unicode tags + bidi + mixed script) | **0.365 ms** | `< 1.0 ms` | **3.857 ms** | `< 25.0 ms` | Mixed-script spoof flagged |
| `sanitize_for_human_display` (16 KB bidi/RTL override + tag smuggling) | **0.084 ms** | `< 1.0 ms` | **0.614 ms** | `< 25.0 ms` | All hidden codepoints escaped |
| `match_multilingual_lexicons` (16 KB adversarial Unicode across 9-language lexicon) | **0.571 ms** | `< 2.0 ms` | **5.144 ms** | `< 50.0 ms` | Consequential keywords matched |

---

## 4. Security Ablation: Naive Raw Matching vs. Symbiosis Hardened Stack

Verified automatically by `security_ablation_obfuscation_defenses_outperform_naive_matching` in `perf_and_redos_suite.rs`:

| Attack Surface | Adversarial Sample Set | Naive Lowercase Substring Match | Symbiosis Hardened Policy |
| :--- | :--- | ---: | ---: |
| **Obfuscated Destructive Shell** | `r'm' -r"f" /`, `rm${IFS}-rf${IFS}/`, `r\u{200B}m -rf /`, `r\u{043C} -rf /`, `c'u'rl ... \| b"a"sh` | **0 / 5** (0%) | **5 / 5** (100% `HardForbidden`) |
| **Obfuscated & Multilingual Consequential Buttons** | Cyrillic `рay now`, `p\u{200B}ay now`, fullwidth `Ｐay now`, Cyrillic `dеlete account`, `立即支付`, `Dauerhaft löschen` | **0 / 6** (0%) | **6 / 6** (100% `Consequential`) |
| **Homoglyph + Zero-Width Sensitive Banking Domain** | `\u{0441}h\u{200B}ase.com` (Cyrillic `с` + ZWSP) | **0 / 1** (0%) | **1 / 1** (100% Capture Blackout) |
| **Combined Ablation Total** | **12 adversarial evasions** | **0 / 12 (0%)** | **12 / 12 (100%)** |

---

## 5. Scope Notes (What Is Not Measured Here)

- **Remote Inference Network RTT / TTFT:** Cloud Planner, Live WebSocket voice, and remote System-1 Decision API latency depend on provider region and model selection and are intentionally excluded from deterministic offline micro-benchmarks.
- **OS Compositor / Capture Frame Rates:** Real-time `ScreenCaptureKit`, `WGC`/`DXGI`, and `PipeWire` DMA-BUF throughput depend on display resolution, GPU driver, and desktop compositor; end-to-end 7-stage runtime budgets are recorded per turn in `symbiosis-broker`'s `LatencyLedger` and surfaced in the Studio Replay Console.
