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

### Cloud Decision APIs (Zero-SDK `reqwest` `rustls-tls`)

| Backend | Endpoint | Model Examples | Wire Shape |
| :--- | :--- | :--- | :--- |
| **Gemini Decision 2** | `POST /v1beta/decisions` | `gemini-decision-2` | Typed `requests[]` with `mode` (`noul`/`choice`/`score`), `prompt`, `options`, returning calibrated `probabilities[]` with zero generated tokens. |
| **OpenAI Decisions** | `POST /v1/decisions` | `gpt-6-luna` | OpenAI Decisions API payload (`model`, `input`, `decision_type`, `choices`), returning calibrated `scores` and `selected_index`. |
| **TypeSafe Jev** | `POST /v1/systemone` | `jev-1` | SystemOne typed decision request (`task`, `context`, `candidates`), returning calibrated logit-derived probabilities. |
| **Liquid d1.3** | `POST /v1/decisions` | `liquid-d1.3` | Compact sub-50 ms decision endpoint compatible with `choice`/`noul` schemas. |
| **Cloudflare Clef** | Workers AI edge endpoint | `clef-1` | Edge-deployed low-latency calibrated classifier for `noul`/`choice` prompts. |

### Local Open-Weights & Universal First-Token Logprobs

| Backend | Runtime | Wire Strategy |
| :--- | :--- | :--- |
| **NVIDIA Nemotron 3.5 Decision 8B** | Local vLLM / SGLang / llama.cpp | Native decision head or single-token logprob extraction over constrained choice tokens. |
| **VLX-Decide-2B** | Local ONNX / llama.cpp | Vision-language System-1 decider for compact screen crops + candidate controls. |
| **Universal Ollama / llama.cpp Logprobs** | `POST /v1/chat/completions` | Sends `max_tokens: 1`, `top_logprobs: 20`, `temperature: 0`, `think: false` (disabling reasoning preambles). Extracts exact logprobs for candidate option labels (`A`, `B`, `C`, ... or `YES`/`NO`), exponentiates, and normalizes via log-sum-exp into calibrated `[0, 1]` probabilities. |
| **Main-Provider Fallback** | Configured Planner provider | Used only if no dedicated cloud/local decider is configured, constrained to single-token logprobs or strict structured output. |
| **Deterministic L0 Local Floor** | In-process `LocalDecider` | Zero-network heuristic/keyword baseline used in offline tests and as a deterministic floor alongside `SafetyGate`. |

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
