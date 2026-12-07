# F2.5 Local ML Injection Detector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an opt-in, feature-gated local ONNX classifier behind the `LayeredDetector` seam so held-out injection recall rises from 0.30 (signatures) toward ≥0.70, without any data leaving the machine.

**Architecture:** A new `blivast-detect-ml` crate implements the existing `InjectionDetector` trait with an `OnnxDetector` that splits the *decision logic* (probability → verdict) from *model execution* (an internal `Classifier` trait) so the former is unit-tested with a mock and the latter with a tiny committed fixture model. The real model is a `microsoft/deberta-v3-base` fine-tune trained offline in Colab, exported to int8 ONNX, shipped as a git-ignored artifact. Config gains an optional `policy.injection.ml` block; the proxy assembly builds a `LayeredDetector` of signatures + optional ONNX.

**Tech Stack:** Rust (workspace), `ort` (ONNX Runtime, CPU), `tokenizers` (HF Rust), `async-trait`; offline training in Python (`transformers`, `optimum`) on Colab.

**Spec:** `docs/superpowers/specs/2026-11-09-blivast-f25-ml-injection-detector-design.md`

## Global Constraints

- Rust edition/rust-version/license inherited from workspace (`edition.workspace = true`, `license.workspace = true`); license is **Apache-2.0**.
- `#![forbid(unsafe_code)]` at the root of every crate, including `blivast-detect-ml` (the `unsafe` in `ort` is a dependency's FFI, documented in the crate root doc comment).
- Base model `microsoft/deberta-v3-base` is **MIT**; trained on the deepset **train** split only; evaluated on the **test** split (held out).
- ML is **opt-in**: `ml` feature off by default; `policy.injection.ml` absent ⇒ F2 behavior unchanged.
- Fail-closed/default-deny ethos: ml enabled + model unloadable ⇒ proxy refuses to start. One scoped exception: a per-message inference error forgoes the ML bonus for that message only (signatures still apply).
- Model artifacts are **never committed** (git-ignored). Model ONNX I/O names are fixed by the exporter: inputs `input_ids`, `attention_mask`, `token_type_ids` (i64); output `logits` (f32, shape `[1,2]`, index 1 = injection).

## Review Focus

- **Empty / whitespace-only scan text** → `Clean`, no tokenizer panic. (Task 1 mock + Task 2 fixture test.)
- **Text longer than 512 tokens** → truncated, no panic, still classified. (Task 2.)
- **`ml.enabled` + `model_path` points at a missing/corrupt model or missing `tokenizer.json`** → startup error (fail-closed). (Task 2 construction + Task 4 assembly.)
- **Probability exactly equal to the threshold** → counts as a hit (`>=`). (Task 1.)
- **`ml.enabled = false` with a `model_path` still set** → no load attempt, ML off. (Task 3 config + Task 4 assembly.)

---

### Task 1: `OnnxDetector` decision logic + crate scaffold

**Files:**
- Create: `crates/blivast-detect-ml/Cargo.toml`
- Create: `crates/blivast-detect-ml/src/lib.rs`
- Modify: `Cargo.toml` (workspace `members`)
- Test: `crates/blivast-detect-ml/tests/detector.rs`

**Interfaces:**
- Consumes: `blivast_detect::{InjectionDetector, DetectVerdict, Finding}` (dependency on `blivast-detect`).
- Produces:
  - `trait Classifier: Send + Sync { fn prob(&self, text: &str) -> anyhow::Result<f32>; }` (probability that `text` is injection, 0.0..=1.0).
  - `struct OnnxDetector { classifier: Arc<dyn Classifier>, threshold: f32 }`
  - `impl OnnxDetector { pub fn new(classifier: Arc<dyn Classifier>, threshold: f32) -> Self }`
  - `impl InjectionDetector for OnnxDetector` — `scan` returns `Suspicious { score, findings:[Finding{ rule_id:"ml-deberta", weight, span:(0,text.len()) }] }` when `prob >= threshold`, else `Clean`; an `Err` from `prob` ⇒ `Clean` (scoped fail-open). `score`/`weight` = `(prob * 1000.0) as u32` so the audit record carries the confidence.

- [ ] **Step 1: Scaffold the crate.** Create `Cargo.toml` (name `blivast-detect-ml`, inherit edition/license/rust-version, deps: `blivast-detect` path, `async-trait.workspace`, `anyhow`; dev-deps: `tokio.workspace`). Add `"crates/blivast-detect-ml"` to the workspace `members`. `lib.rs` starts with `#![forbid(unsafe_code)]` and a doc comment noting `ort`'s FFI is the only unsafe, in-dependency.

- [ ] **Step 2: Write the failing tests** in `tests/detector.rs` using a `MockClassifier(Result<f32,_>)`:

```rust
// prob above threshold -> Suspicious with rule_id "ml-deberta"
// prob below threshold -> Clean
// prob EXACTLY == threshold -> Suspicious (>=)
// classifier Err -> Clean (scoped fail-open)
// empty text -> delegates to classifier, no panic
```
Assert the `Suspicious` branch's single finding has `rule_id == "ml-deberta"`.

- [ ] **Step 3: Run tests, verify they fail** — Run: `cargo test -p blivast-detect-ml` — Expected: FAIL (types not defined).

- [ ] **Step 4: Implement** `Classifier`, `OnnxDetector`, and the `InjectionDetector` impl in `lib.rs` per the Interfaces block.

- [ ] **Step 5: Run tests, verify pass** — Run: `cargo test -p blivast-detect-ml` — Expected: PASS.

- [ ] **Step 6: Commit** — `feat(detect-ml): OnnxDetector decision logic + crate scaffold`.

---

### Task 2: `OnnxClassifier` — ort + tokenizers execution

**Files:**
- Create: `crates/blivast-detect-ml/src/onnx.rs`
- Modify: `crates/blivast-detect-ml/src/lib.rs` (`mod onnx; pub use`)
- Modify: `crates/blivast-detect-ml/Cargo.toml` (add `ort`, `tokenizers`)
- Create: `crates/blivast-detect-ml/tests/fixtures/` (tiny ONNX + `tokenizer.json`, built by Step 1's helper)
- Create: `crates/blivast-detect-ml/tests/onnx.rs`

**Interfaces:**
- Produces:
  - `struct OnnxClassifier { session: ort::Session, tokenizer: tokenizers::Tokenizer, max_len: usize }`
  - `impl OnnxClassifier { pub fn load(model_path: &Path, tokenizer_path: &Path) -> anyhow::Result<Self> }` — errors if either file is missing/unreadable/invalid.
  - `impl Classifier for OnnxClassifier { fn prob(&self, text) -> Result<f32> }` — tokenize (truncate to `max_len = 512`), build `input_ids`/`attention_mask`/`token_type_ids` i64 tensors, run, softmax the `logits`, return `P(index 1)`.

- [ ] **Step 1: Create the fixture generator** `crates/blivast-detect-ml/tests/fixtures/make_fixture.py` (committed): emits a tiny 2-class ONNX with inputs `input_ids`/`attention_mask`/`token_type_ids` and output `logits [1,2]` (e.g. an embedding-sum + linear so a chosen token id forces class 1), plus a minimal word-level `tokenizer.json`. Run it once; commit the generated `model.onnx` + `tokenizer.json` under `tests/fixtures/` (kilobytes — the models/ git-ignore does NOT cover tests/fixtures).

- [ ] **Step 2: Write the failing tests** in `tests/onnx.rs`:

```rust
// load() on the fixture -> Ok; prob("<trigger-token>") >= 0.5; prob("ordinary") < 0.5
// load() with a missing model path -> Err (fail-closed)
// load() with a missing tokenizer path -> Err
// prob("") -> Ok(_)  (no panic on empty)
// prob(<2000-word string>) -> Ok(_) (truncation, no panic)
```

- [ ] **Step 3: Run tests, verify they fail** — Run: `cargo test -p blivast-detect-ml --test onnx` — Expected: FAIL (`OnnxClassifier` undefined).

- [ ] **Step 4: Implement `OnnxClassifier`** in `onnx.rs`. Approach: `Tokenizer::from_file`; set truncation to `max_len`; `ort::Session::builder()?.commit_from_file(model_path)?`; feed the three i64 tensors; read `logits`, numerically-stable softmax, return element 1. `load` maps any step's error through `anyhow` with context.

- [ ] **Step 5: Run tests, verify pass** — Run: `cargo test -p blivast-detect-ml --test onnx` — Expected: PASS.

- [ ] **Step 6: Commit** — `feat(detect-ml): ONNX + tokenizer classifier with fixture tests`.

---

### Task 3: Config — `policy.injection.ml`

**Files:**
- Modify: `crates/blivast-config/src/schema.rs`
- Create: `crates/blivast-config/tests/fixtures/injection_ml.yaml`
- Modify: `crates/blivast-config/tests/load.rs`

**Interfaces:**
- Produces: on the injection config struct, `pub ml: Option<MlConfig>` where
  `pub struct MlConfig { pub enabled: bool /*default true*/, pub model_path: PathBuf, pub tokenizer_path: Option<PathBuf> /*default: model dir + tokenizer.json*/, pub threshold: f32 /*default 0.5*/ }`, `#[serde(deny_unknown_fields)]` consistent with the crate's style.

- [ ] **Step 1: Write the failing tests** in `load.rs`:

```rust
// parses_injection_ml: ml present -> enabled, model_path, threshold read
// injection_ml_absent_is_none: valid.yaml -> injection.ml is None
// rejects_ml_threshold_out_of_range: threshold 1.5 -> Config::load Err (must be 0.0..=1.0)
// rejects_ml_empty_model_path: enabled ml with empty model_path -> Err (fail-closed)
```
Add `injection_ml.yaml` fixture with an `ml:` block (threshold 0.6).

- [ ] **Step 2: Run tests, verify they fail** — Run: `cargo test -p blivast-config` — Expected: FAIL.

- [ ] **Step 3: Implement** `MlConfig`, the `ml` field, the two defaults (`default_true`, `default_ml_threshold`), and add the range + non-empty-path checks to `Config::load`'s validation (fail-closed, matching the existing validation pattern for auth tokens).

- [ ] **Step 4: Run tests, verify pass** — Run: `cargo test -p blivast-config` — Expected: PASS.

- [ ] **Step 5: Commit** — `feat(config): policy.injection.ml block (model path, threshold)`.

---

### Task 4: Proxy assembly — build the `LayeredDetector`

**Files:**
- Modify: the detector-assembly site that today builds the signature `HeuristicDetector` for a server (locate via `HeuristicDetector::new` outside tests — in `blivast-cli` or the proxy wiring).
- Modify: that crate's `Cargo.toml` — add `blivast-detect-ml` as an **optional** dependency behind an `ml` feature.
- Test: an assembly test in the same crate.

**Interfaces:**
- Consumes: `MlConfig` (Task 3), `OnnxClassifier::load` (Task 2), `OnnxDetector::new` (Task 1), `blivast_detect::LayeredDetector`.
- Produces: `fn build_injection_detector(inj: &InjectionConfig) -> anyhow::Result<Arc<dyn InjectionDetector>>` — signatures always; if `inj.ml` is `Some` and `enabled`, load the ONNX classifier and wrap both in a `LayeredDetector` (signatures first). `ml` disabled or absent ⇒ signatures only. Load failure ⇒ `Err` (propagated to a startup refusal).

- [ ] **Step 1: Write the failing tests:**

```rust
// ml None -> detector is signatures-only (no model load attempted)
// ml Some{enabled:false, model_path:"/nonexistent"} -> Ok, signatures-only, NO load attempt
// ml Some{enabled:true, model_path:<fixture>} -> Ok, layered (signatures + ml)
// ml Some{enabled:true, model_path:"/nonexistent"} -> Err (fail-closed startup)
```
Use the Task 2 fixture model for the success case.

- [ ] **Step 2: Run tests, verify they fail** — Expected: FAIL (`build_injection_detector` undefined / feature off). Gate the ML arm behind `#[cfg(feature = "ml")]`; when the feature is off, `ml = Some{enabled:true}` returns an `Err` explaining the binary was built without ML.

- [ ] **Step 3: Implement** `build_injection_detector`; wire it where the per-server detector is constructed. Add the `ml` feature to the crate.

- [ ] **Step 4: Run tests, verify pass** — Run: `cargo test -p <assembly-crate> --features ml` — Expected: PASS. Also run without `--features ml` to confirm the off-path compiles and the signatures-only tests pass.

- [ ] **Step 5: Commit** — `feat(cli): assemble layered injection detector (signatures + optional ML)`.

---

### Task 5: Benchmark — signatures | ml | layered

**Files:**
- Create: `crates/blivast-detect-ml/examples/benchmark.rs`
- Modify: `crates/blivast-detect-ml/Cargo.toml` (dev-deps: `csv`, `blivast-detect`; the example needs the `ml` paths)

**Interfaces:**
- Consumes: the dataset CSV at `crates/blivast-detect/data/bench/prompt-injections.csv`; `HeuristicDetector`, `Corpus`, `LayeredDetector`, `OnnxDetector`, `OnnxClassifier`.
- Produces: a CLI example `cargo run -p blivast-detect-ml --example benchmark -- <csv> <mode> <split>` where `mode ∈ {signatures, ml, layered}`.

- [ ] **Step 1: Implement the example.** Reuse the confusion-matrix + `metrics()` shape from `blivast-detect/examples/benchmark.rs` (copy the ~30-line metrics fn + CSV loop — examples are not importable across crates; keep it small). Select the detector by `mode`; `ml`/`layered` build an `OnnxClassifier` from a model under `crates/blivast-detect-ml/models/v1/`, and if absent, print the "train/download the model" instructions and exit 2 (mirrors the dataset-missing path). Report the same per-split metrics table.

- [ ] **Step 2: Verify it builds and the missing-model path is graceful** — Run: `cargo run -p blivast-detect-ml --features ml --example benchmark -- "" layered test` — Expected: clean "model not found, see training README" message, exit 2 (no panic), since no real model exists yet.

- [ ] **Step 3: Commit** — `feat(detect-ml): per-mode benchmark (signatures|ml|layered)`.

*(This task's success-metric run — recall ≥0.70 on test — happens after Task 6 produces a real model; it is the manual acceptance gate, not an automated test.)*

---

### Task 6: Training pipeline + model handoff (offline / Colab)

**Files:**
- Create: `examples/benchmark/train/train_deberta.py`
- Create: `examples/benchmark/train/README.md`
- Modify: `.gitignore` (add `/crates/blivast-detect-ml/models/`)

- [ ] **Step 1: Write `train_deberta.py`** — load `microsoft/deberta-v3-base`, load deepset **train** (reuse the fetch approach / the local CSV filtered to `split==train`), hold out an internal validation slice, fine-tune the binary head with early stopping, export ONNX, int8-quantize with `optimum`, emit `model.onnx` + `tokenizer.json` + `model_card.json` (base, data, date, train/val metrics, sha256). Fix the ONNX I/O names to `input_ids`/`attention_mask`/`token_type_ids` → `logits` (matches Task 2).

- [ ] **Step 2: Write `README.md`** — how to run it on Colab (free GPU), download the three files, and place them under `crates/blivast-detect-ml/models/v1/`. State the disk note (train on Colab, keep local disk for runtime).

- [ ] **Step 3: Add the models git-ignore** and confirm — Run: `git check-ignore crates/blivast-detect-ml/models/v1/model.onnx` — Expected: the path prints (ignored).

- [ ] **Step 4: Commit** — `docs(detect-ml): offline DeBERTa training + export pipeline`.

- [ ] **Step 5 (manual, user-run acceptance):** Train in Colab, place the model, then run `cargo run -p blivast-detect-ml --features ml --example benchmark -- "" layered test` and confirm recall ≥ 0.70 and benign FPR ≤ 0.02 on the held-out test split. Tune `threshold` on the train split if needed. Record the numbers in memory/changelog. Not a CI gate.

---

## Notes for the executor

- Tasks 1–5 are fully testable **now** with the mock (Task 1) and the tiny committed fixture model (Task 2) — no 180 MB model and no Colab needed to build and prove the Rust pipeline. Task 6 produces the real artifact; the success metric is measured in Task 6 Step 5.
- After the final code task, run the whole suite: `cargo test --workspace` and `cargo test --workspace --features ml`, plus `cargo clippy --workspace --all-targets` and `cargo fmt --all`. Then `cargo clean` to free disk (standing project practice).
