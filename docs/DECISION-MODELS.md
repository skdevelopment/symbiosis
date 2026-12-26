# System-1 Decision Models & 3-Tier Grounding Funnel

## 1. Why System-1 Decision Models?

Traditional computer-use agents invoke an autoregressive LLM/VLM for every micro-decision ("did the dialog close?", "which of these 6 'Save' buttons matches the user's intent?", "is this screen asking for credentials?"). Generating chain-of-thought or JSON tokens adds 400–2,500 ms per step and produces uncalibrated text.

Symbiosis introduces a dedicated **System-1 `Decider` role** (`crates/symbiosis-decider`) with **`output_tokens = 0`**:
- Evaluates structured **binary (`noul`)**, **multiple-choice (`choice`)**, and **calibrated scalar (`score`)** queries in a single prefill/forward pass.
- Returns calibrated probabilities in `[0.0, 1.0]`.
- Supports **batched queries** so risk classification, control disambiguation, and screen-state verification execute together in one round-trip.

---

## 2. The `Decider` Trait Contract

Every System-1 backend implements three core primitives (batchable in a single request):

| Primitive | Input | Output | Typical Use in Symbiosis |
| :--- | :--- | :--- | :--- |
| **`noul`** (Yes/No/Uncertain) | Context + binary proposition | Calibrated `p_yes`, `p_no`, optional `p_uncertain` in `[0, 1]` | Verify post-action state, detect prompt injection, check whether a dialog implies payment/deletion |
| **`choice`** (K-way) | Context + `options: Vec<String>` (numbered candidate controls) | Probability distribution summing to `1.0` over options | Tier 2 control disambiguation over A11y/OCR candidate lists |
| **`score`** (Scalar) | Context + rubric/criterion | Calibrated scalar in `[0.0, 1.0]` | Confidence gating for speculative grounding or escalation to Tier 3 |

---

## 3. Supported Backends & Wire Protocols

### Default Cloud & Local Logprobs Backends (Zero-SDK `reqwest` `rustls-tls`)

| Backend | Endpoint | Default Model | Wire Strategy |
| :--- | :--- | :--- | :--- |
| **Gemini 2.5 Flash-Lite Logprobs (Default Cloud)** | `POST /v1beta/models/gemini-2.5-flash-lite:generateContent` | `gemini-2.5-flash-lite` | Requests `maxOutputTokens: 1`, `responseLogprobs: true`, `temperature: 0`, extracts candidate option logprobs, and normalizes via log-sum-exp into calibrated `[0, 1]` probabilities. |
| **Universal Ollama / llama.cpp Logprobs (Default Local Fallback)** | `POST /v1/chat/completions` | User's local Ollama / `llama.cpp` model | Sends `max_tokens: 1`, `logprobs: true`, `top_logprobs: 20`, `temperature: 0`. Extracts exact logprobs for candidate option labels (`A`, `B`, `C`, ... or `YES`/`NO`) and normalizes via log-sum-exp into calibrated `[0, 1]` probabilities. |
| **OpenAI / OpenRouter Logprobs** | `POST /v1/chat/completions` | Configured OpenAI / OpenRouter model | Standard single-token logprobs (`max_tokens: 1`, `logprobs: true`, `top_logprobs: 20`) over constrained option labels. |
| **NVIDIA Nemotron 8B (Local)** | Local vLLM / SGLang / llama.cpp | `nvidia/Llama-3.1-Nemotron-8B` | Single-token logprob extraction over constrained choice tokens. |
| **Deterministic L0 Local Floor** | In-process `LocalDecider` | None (zero network) | Zero-network heuristic/keyword baseline used in offline tests and as a deterministic floor alongside `SafetyGate`. |

### Opt-In Custom Decision API URLs

Dedicated zero-output-token decision endpoints remain supported strictly as **opt-in custom URLs** when explicitly configured by the user:

| Opt-In Backend | Custom Endpoint | Wire Shape |
| :--- | :--- | :--- |
| **Gemini Decision 2 (Custom URL)** | Custom `/v1beta/decisions` | Typed `requests[]` with `mode` (`noul`/`choice`/`score`), `prompt`, `options`, returning calibrated `probabilities[]`. |
| **OpenAI Decisions (Custom URL)** | Custom `/v1/decisions` | Decision payload (`model`, `input`, `decision_type`, `choices`), returning calibrated `scores` and `selected_index`. |
| **TypeSafe Jev / Liquid d1.3 / Cloudflare Clef (Custom URL)** | Custom `/v1/systemone` or `/v1/decisions` | Typed decision request (`task`, `context`, `candidates`), returning calibrated logit-derived probabilities. |

---

## 4. Reliability & Calibration Wrappers

Symbiosis composes reliability guarantees around any `Decider` implementation:

### 4.1 Forward + Reversed Option Bias Cancellation (`BiasCancelingDecider`)
LLMs exhibit positional bias (favoring option `A` or the final option in a list). For every `choice` query (and optionally `noul` polarity pairs):
1. Run the forward permutation `[O_0, O_1, ..., O_{k-1}]` -> probabilities `P_fwd`.
2. Run the reversed permutation `[O_{k-1}, ..., O_1, O_0]` -> map probabilities back to original indices `P_rev`.
3. Average: `P_calibrated[i] = 0.5 * (P_fwd[i] + P_rev[i])`, then renormalize.
4. Measure positional disagreement `max_i |P_fwd[i] - P_rev[i]|`; if disagreement exceeds threshold (e.g., `0.35`), mark confidence low and escalate to Tier 3 or user confirmation.

### 4.2 250 ms Fail-Closed Escalation (`FailClosedDecider`)
- Every System-1 decision call executes under a hard **`250 ms`** timeout budget (configurable downward, never infinite).
- On timeout, network error, or invalid probability distribution, `FailClosedDecider` **never fails open**:
  - For safety/risk queries: returns conservative escalation (`escalate = true`, high risk probability) forcing human approval or halt.
  - For grounding `choice` queries: returns low-confidence escalation to Tier 3 VLM / crop zoom rather than guessing a click target.

### 4.3 Temperature Calibration
Each backend profile carries a fitted scalar temperature `T > 0` applied in logit space before softmax normalization so confidence thresholds (`>= 0.85` auto-ground, `< 0.85` escalate) remain consistent across Gemini, OpenAI, Jev, and local Ollama models.

---

## 5. The 3-Tier Grounding Funnel

Symbiosis resolves user intent to exact screen coordinates through a cascading funnel that stops at the fastest confident tier:

```mermaid
flowchart TD
    Intent["User Intent + ScopeGuard"]
    T0["Tier 0 (<1 ms)\nLocal Grammar + Semantic AX Recipes"]
    T1["Tier 1 (<5 ms)\nOS A11y Tree + Dirty-Rect OS/ONNX OCR"]
    T2["Tier 2 (15-120 ms)\nSystem-1 Decider choice over numbered controls\n(BiasCanceling + 250 ms FailClosed)"]
    T3["Tier 3 (250-1200 ms)\nVLM / Local VLA (Dexter-1 0.8B, Holo-3.1-0.8B, Deixis, UI-TARS)\n+ 2x Crop Zoom + Negation Parity Guard"]
    Exec["SafetyGate -> Approval (if consequential) -> Execute"]

    Intent --> T0
    T0 -- "Exact deterministic match" --> Exec
    T0 -- "No exact match" --> T1
    T1 -- "Single unambiguous control" --> Exec
    T1 -- "Multiple candidates (2..N)" --> T2
    T2 -- "Calibrated p >= 0.85 & low bias delta" --> Exec
    T2 -- "Low confidence / canvas-only UI / timeout" --> T3
    T3 --> Exec
```

### Tier Details
- **Tier 0 (`<1 ms`):** Direct grammar matches ("scroll down", "press enter", "switch tab") and semantic accessibility recipes (exact unique role + title in focused app).
- **Tier 1 (`<5 ms`):** Merges native A11y nodes (`AXUIElement` / `IUIAutomation2` / `AT-SPI2`) with fast dirty-rect OS or local ONNX OCR. Filters disabled/off-screen controls and resolves unique matches immediately.
- **Tier 2 (`15–120 ms`):** Numbers the top-K candidate controls and invokes the System-1 `Decider` `choice` primitive wrapped with `BiasCancelingDecider` and `FailClosedDecider`.
- **Tier 3 (`250–1,200 ms`):** Invokes a multimodal VLM or dedicated local GUI VLA (`Dexter-1 0.8B`, `Holo-3.1-0.8B`, `Deixis`, `UI-TARS`) with **2× crop zoom** around candidate regions for fine coordinate refinement.

### `Allow` / `Don't Allow` Negation Parity Guard
Before executing any click resolved by Tier 2 or Tier 3 on a confirmation/permission dialog:
- Extract the target label and sibling button labels around the resolved bounding box.
- Verify negation parity: if the planned action polarity (`affirm` vs `deny`) conflicts with negation prefixes (`Don't`, `Do not`, `Never`, `Cancel`, `Deny`, `Reject`, `Block`, `Delete`), **abort execution immediately** and surface the mismatch to the user.
