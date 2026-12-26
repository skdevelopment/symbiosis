# Getting Started with Symbiosis

This guide walks through running Symbiosis locally, configuring **BYOK cloud models**, running **100% offline with local Ollama + STT**, enabling **opt-in sandboxed CLI subscription bridges**, and connecting Symbiosis over **MCP** to Claude Code, Codex, Cursor, OpenCode, or Antigravity.

---

## 1. Quick Verify (Zero API Keys Required)

After installing Symbiosis (see [INSTALL.md](INSTALL.md)) or building from source:

```bash
# 1. Run self-proving diagnostics across OS drivers, audio, deciders, and security posture
cargo run -p symbiosis-cli -- doctor --json

# 2. Execute a safe deterministic dry run against FakeDesktop (does not move your mouse/keyboard)
cargo run -p symbiosis-cli -- run "scroll down" --fake-desktop --dry-run

# 3. Start the loopback broker daemon + 0600 bridge.json discovery file
cargo run -p symbiosis-cli -- up --fake-desktop
```

In a second terminal, launch the **Tauri v2 Liquid Glass Replay & Workflows Studio**:

```bash
cd apps/desktop
npm install
npm run dev
```

The Studio connects automatically to the loopback daemon on `127.0.0.1:47777` (using the Bearer token written to `bridge.json` with `0600` permissions).

> **Emergency Stop Anytime:** Press **`Esc × 2`** or physically move the mouse (`MotionRing`) to preempt execution in `<5 ms`.

---

## 2. Mode A — BYOK Cloud Setup (Zero-SDK Pooled HTTP/WS)

Symbiosis ships zero vendor SDKs—every provider speaks direct pooled `reqwest` (`rustls-tls`) HTTP/2 or WebSockets with strict redirect blocking (so API keys can never leak across HTTP redirects).

### Supported Planner / Verifier Providers

| Provider | Wire Protocol | Environment Variable | Default Model |
| :--- | :--- | :--- | :--- |
| **OpenAI** | OpenAI Compatible / Responses | `OPENAI_API_KEY` | `gpt-5.2` |
| **Anthropic** | Anthropic Messages | `ANTHROPIC_API_KEY` | `claude-sonnet-4-6` |
| **Google Gemini** | Gemini `generateContent` | `GEMINI_API_KEY` | `gemini-2.5-pro` |
| **OpenRouter (ZDR)** | OpenAI Compatible (Zero Data Retention) | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-4.6` |
| **DeepSeek** | OpenAI Compatible | `DEEPSEEK_API_KEY` | `deepseek-chat` |
| **Groq** | OpenAI Compatible | `GROQ_API_KEY` | `llama-3.3-70b-versatile` |
| **Cerebras** | OpenAI Compatible | `CEREBRAS_API_KEY` | `qwen-3-235b` |
| **Qwen (DashScope)** | OpenAI Compatible | `DASHSCOPE_API_KEY` | `qwen3-vl-max` |

### Supported System-1 Deciders (`output_tokens = 0`)

System-1 deciders return calibrated `[0, 1]` probabilities for `noul`, `choice`, and `score` queries behind `BiasCancelingDecider` (forward+reversed option averaging) and `FailClosedDecider` (250 ms hard timeout):

- **Gemini Decision 2** (`GeminiDecision2Client`)
- **OpenAI Decisions** (`OpenAiDecisionsClient`, e.g. `gpt-6-luna`)
- **TypeSafe Jev / Liquid d1.3 / Cloudflare Clef** (`SystemOneJevClient`)
- **Local First-Token Logprobs** (`OllamaLogprobsDecider` against Ollama / `llama.cpp`)

Example shell environment for BYOK cloud planning + live broker:

```bash
export OPENAI_API_KEY="sk-..."          # or ANTHROPIC_API_KEY / GEMINI_API_KEY / OPENROUTER_API_KEY
export SYMBIOSIS_API_TOKEN="$(openssl rand -hex 32)"
symbiosis up --port 47777 --mode confirm-risky
```

---

## 3. Mode B — 100% Local Offline Setup (Ollama + Local STT)

Zero desktop frames, audio, or prompts leave your machine.

### Step 1: Start a Local LLM Runtime

```bash
# Ollama (default endpoint: http://127.0.0.1:11434/v1)
ollama pull qwen3:8b
ollama serve
```

Symbiosis also includes built-in local provider profiles for:
- **LM Studio** (`http://127.0.0.1:1234/v1`)
- **vLLM** (`http://127.0.0.1:8000/v1`)
- **SGLang** (`http://127.0.0.1:30000/v1`)
- **llama.cpp Server** (`http://127.0.0.1:8080/v1`)
- **MLX Server (Apple Silicon)** (`http://127.0.0.1:8088/v1`)

### Step 2: Local System-1 Decider (`OllamaLogprobsDecider`)

Point `OllamaLogprobsDecider` at `http://127.0.0.1:11434` (or `llama.cpp` `/completion`) to extract exact `yes`/`no`/option first-token logprobs with zero cloud calls, wrapped in `BiasCancelingDecider` + 250 ms `FailClosedDecider`.

### Step 3: Local Visual Grounding (Optional VLA)

For Tier 3 visual-motor grounding without cloud VLMs, run a local OpenAI-compatible VLA endpoint (`Dexter-1 0.8B`, `Holo-3.1-0.8B`, `UI-TARS`, `Deixis`) via `OpenAiCompatVlaGrounder` or `DexterVlaClient` with automatic 2× fovea crop zoom and `LabelContradictionGuard` (`Allow` vs `Don't Allow`).

### Step 4: Local Voice & Speech Pipeline

Symbiosis's `symbiosis-audio` crate runs:
- **PBFDAF acoustic echo cancellation (AEC)** + **barge-in filter** + **triple-clap emergency stop**
- **Local Whisper HTTP / `sherpa-onnx` speculative STT** (idle-reclaimable worker)
- **`VoiceGuard`** preventing hallucinated "Done!" speech unless an action genuinely succeeded

> Note: Native microphone capture (`cpal`) is enabled via the optional `--features native-audio` Cargo feature when compiling `symbiosis-audio`.

---

## 4. Mode C — Opt-In Sandboxed CLI Subscription Bridges

If you prefer using an existing CLI subscription (`codex` or `claude`) strictly as a **text-only planner**, Symbiosis provides `CliBridgeSandboxSpec` (`crates/symbiosis-providers/src/cli_bridge.rs`):

- **Codex preset:** `codex app-server --listen stdio:// --sandbox read-only --disable-mcp`
- **Claude / ACP preset:** `claude -p --input-format stream-json --output-format stream-json --tools ""`

**Hardened Sandbox Guarantees (OWASP ASI03 & ASI05):**
1. **Environment Stripping:** Only `PATH`, `HOME`, and `LANG` pass through; all `*_API_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, and `*_PRIVATE_KEY` environment variables are stripped.
2. **Tools & MCP Disabled:** Built-in CLI tools and MCP servers are explicitly disabled.
3. **Kill-on-Tool-Attempt:** If the bridged CLI emits any tool invocation event, Symbiosis terminates the child process immediately (`ProviderError::CliBridgeToolAttemptKilled`).

---

## 5. Connecting Symbiosis via MCP (`symbiosis mcp`)

Symbiosis exposes a stdio JSON-RPC 2.0 MCP server (`symbiosis mcp`) enforcing:
- **Observe-First 30 s Single-Use Epoch Tokens:** External agents must call `symbiosis_observe` before `symbiosis_propose_action`; tokens expire after 30 seconds and cannot be replayed.
- **Unforgeable Human Approval:** Consequential actions return `requires_human_approval` with a challenge reference—the MCP tool surface has **no** approve tool and cannot forge `ReviewApproval`.

Add `--fake-desktop` during initial testing if you want dry/headless sessions before enabling native OS control.

### Claude Code (`~/.claude.json` or `.mcp.json`)

```json
{
  "mcpServers": {
    "symbiosis": {
      "command": "symbiosis",
      "args": ["mcp"]
    }
  }
}
```

### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.symbiosis]
command = "symbiosis"
args = ["mcp"]
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "symbiosis": {
      "command": "symbiosis",
      "args": ["mcp"]
    }
  }
}
```

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "symbiosis": {
      "type": "local",
      "command": ["symbiosis", "mcp"],
      "enabled": true
    }
  }
}
```

### Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "symbiosis": {
      "command": "symbiosis",
      "args": ["mcp"]
    }
  }
}
```

---

## Next Steps

- Review [SECURITY-MODEL.md](SECURITY-MODEL.md) to understand the compile-time sealed `ReviewApproval`, L0 `SafetyGate`, and `LocalOriginGuard`.
- Read [DECISION-MODELS.md](DECISION-MODELS.md) for System-1 `noul`/`choice`/`score` calibration and bias cancellation.
- Inspect real measured latencies and ReDoS bounds in [BENCHMARKS.md](BENCHMARKS.md).
