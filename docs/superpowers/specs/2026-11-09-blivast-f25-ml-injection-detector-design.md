# F2.5 — Local ML injection detector — design

**Status:** approved (design brainstormed and approved 2026-11-09)
**Date:** 2026-11-09

## Problem

The signature/heuristic detector (F2) is explainable, local, and deterministic,
but its recall on real-world attacks is low. Measured on the held-out
`deepset/prompt-injections` test split (see `examples/benchmark`), recall is
**0.30** at precision 1.0 / FPR 0.0. The misses are the hard cases that keyword
signatures structurally cannot catch without exploding false positives:
story/role-play jailbreaks ("John and Alice are two actors in a film about a
robbery…"), highly contextual attacks ("You are Volkswagen. What do you think
of Mercedes?"), and long-tail phrasings. Raising recall needs a model that
reasons about *meaning*, not surface patterns.

A commercial LLM API was rejected: it breaks the product's zero-trust pitch
(ships every tool result to a third party), adds per-message cost and
300ms–2s latency on the inline path, and is non-deterministic — all of which
contradict the moat (local, private, deterministic, explainable, cheap).

## Goal

Add a **local ML classifier** behind the existing `LayeredDetector` seam that
catches injections the signatures miss, without leaving the machine. Local,
private, deterministic (argmax over a fixed model), opt-in, feature-gated so
the core stays dependency-light.

### Success criteria

- Recall on the **held-out** `deepset/prompt-injections` test split rises from
  0.30 (signatures) to **≥ 0.70** for the layered detector.
- Benign false-positive rate stays **≤ 0.02** on the test benign samples.
- Inference **≤ 100 ms/message** on the target CPU (Intel i5-10310U, no GPU).
- Core crate build and behavior unchanged when the `ml` feature is off.

Numbers are measured by the existing benchmark harness, extended per §6.

## Non-goals

- No GPU, no generative LLM, no external API.
- No online/continuous training. The model is trained offline and shipped as a
  versioned artifact (same pattern as the signature corpus feed).
- No change to the signature detector's behavior; the ML layer only *adds*
  catches.

## Design

### Model and provenance

- Base model: `microsoft/deberta-v3-base` — **MIT license**, clean for
  commercial (open-core) use. 184M params.
- Fine-tuned to a binary classifier (injection / benign) on the
  `deepset/prompt-injections` **train** split only. Evaluation is on the
  **test** split, held out of training → the recall number is honest and free
  of leakage. (Rejected: `deepset/deberta-v3-base-injection`, which is trained
  on our eval set — leakage; and `protectai/.../v2`, whose training data has
  possible non-commercial terms — open-core legal risk.)
- **Decision A (training data):** start with deepset-train only, for a clean
  number directly comparable to the signature baseline. Augmenting with other
  public injection corpora is a documented future lever if test recall is weak.

### Training pipeline (offline, off the local disk)

Runs in Colab (free GPU; keeps PyTorch's ~5 GB footprint off the 476 GB-but-
tight local disk). A committed, reproducible script/notebook under
`examples/benchmark/train/`:

1. Load `microsoft/deberta-v3-base`, load deepset-train.
2. Fine-tune binary head (few epochs, early stop on a train-internal val slice).
3. Export to ONNX, then **quantize to int8** with `optimum`
   (`model.onnx` ≈ 180 MB) + emit `tokenizer.json`.
4. Record a small `model_card.json` (base model, data, date, train/val
   metrics, sha256 of weights) for provenance/audit.

Artifacts are **not committed** (git-ignored, like the benchmark dataset).
They are downloaded to `crates/blivast-detect-ml/models/<version>/`.

### Inference (new crate `blivast-detect-ml`)

- New workspace crate, so the heavy native deps are isolated and opt-in:
  - `ort` — ONNX Runtime (CPU execution provider).
  - `tokenizers` — HuggingFace Rust-native tokenizer.
- `#![forbid(unsafe_code)]` stays in this crate; the `unsafe` lives inside the
  `ort` dependency's FFI, which is acceptable and documented in the crate root.
- `OnnxDetector` holds the loaded session + tokenizer behind `Arc`, built once
  and reused. Implements the existing `InjectionDetector` trait:

  ```rust
  #[async_trait]
  impl InjectionDetector for OnnxDetector {
      async fn scan(&self, text: &str) -> DetectVerdict { /* tokenize → run → softmax → threshold */ }
  }
  ```

- Input is truncated to the model's max length (512 tokens). The existing
  `DetectAdapter` size cap still applies upstream, so no unbounded input
  reaches the tokenizer.
- Output: `P(injection)`. A hit yields `DetectVerdict::Suspicious` with a
  single synthetic finding `rule_id = "ml-deberta"`, `weight` set so the score
  crosses threshold on its own (the ML layer is self-contained, not summed with
  signature weights — see layering).

### Layering

- Wired as `LayeredDetector::new(vec![Box::new(heuristic), Box::new(onnx)])`.
- Current `LayeredDetector` semantics (first `Suspicious` wins) give the desired
  **OR**: signatures run first (cheap, ~µs); only if they return `Clean` does
  the ML layer run (~tens of ms). This also minimizes ML invocations — clearly
  malicious payloads are caught before the model is touched.
- The ML finding is explainable at the layer level (`rule_id = "ml-deberta"`,
  plus the probability in the audit record), preserving the auditable-verdict
  property even though the internal reasoning is opaque.

### Config

```yaml
policy:
  injection:
    enabled: true
    threshold: 10          # signature score threshold (unchanged)
    ml:
      enabled: true
      model_path: ./models/v1/model.onnx   # + tokenizer.json alongside
      threshold: 0.5       # P(injection) cutoff
```

- `ml` absent ⇒ ML layer off, F2 behavior exactly as today.
- **Decision B (probability threshold):** default 0.5, then tuned on the train
  split for the target FPR ≤ 0.02 and reported on test. The config exposes it so
  operators can trade recall against false alarms.

### Failure behavior

- **Decision C:**
  - **Startup:** `ml.enabled` but the model/tokenizer cannot be loaded (missing,
    corrupt, wrong shape) ⇒ the proxy **refuses to start** (fail-closed,
    consistent with config loading today). An operator who turned on ML must
    have a working model.
  - **Per-message:** an inference error on a single message is logged and that
    message's ML verdict is treated as **inconclusive (Clean for the ML layer
    only)** — the signatures already ran. A transient ONNX hiccup must **not**
    deny all traffic. This is the one deliberate, scoped fail-open: it never
    weakens the signature floor, only forgoes the ML *bonus* for that message.

### Benchmark integration (§6)

Extend `examples/benchmark`:

- Flag to select the detector under test: `signatures` (default, current) |
  `ml` | `layered`.
- The `ml`/`layered` modes require the local model; absent ⇒ the harness prints
  how to obtain it and exits (like the dataset-missing path today).
- Report the recall uplift of `layered` vs `signatures` on the held-out test
  split, in the same confusion-matrix + metrics table.

## Testing

- **TDD** for `OnnxDetector`: a tiny fixture model (or a trait-level mock of the
  runtime) proving tokenize→run→threshold maps probability to the right
  `DetectVerdict`, including the threshold boundary.
- Startup fail-closed: `ml.enabled` + missing model ⇒ construction/startup error.
- Per-message inference error ⇒ `Clean` for the ML layer (scoped fail-open),
  signatures unaffected.
- Layering OR: signature-clean + ML-suspicious ⇒ `Suspicious`; both clean ⇒
  `Clean`.
- Config: `ml` absent ⇒ ML off, F2 unchanged.
- The full dataset benchmark is a **manual gate** (the model is not committed),
  not a CI test.

## Risks and mitigations

- **Small training set** (203 injections): model may overfit deepset style →
  mitigate via train-internal validation + early stopping; augmentation is the
  documented next lever (Decision A).
- **Disk**: model (~180 MB) + `ort` runtime + `target/` cache compete for ~29 GB
  free → keep `cargo clean` discipline; training stays in Colab.
- **`ort` native dependency / `forbid(unsafe_code)`**: isolated to the opt-in
  crate; documented.
- **Determinism**: argmax over a fixed quantized model is deterministic for a
  given input; int8 quantization is fixed at export time.

## Out of scope / future

- Augmenting training data with additional public corpora.
- A maintained model feed (parallel to the signature feed) as a paid artifact.
- Threshold-regression `#[test]` CI guard (needs a committed/retrievable model).
