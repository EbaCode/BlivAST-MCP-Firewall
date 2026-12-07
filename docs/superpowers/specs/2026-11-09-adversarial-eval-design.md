# Adversarial Detection Evaluation — Design

**Status:** draft for review
**Date:** 2026-11-09
**Owner:** BlivAST
**Scope:** F0–F5 (measure → evade → indirect → close gaps → retrain → CI gate)

## Goal

Prove, with honest and reproducible numbers, how well BlivAST's injection
detection holds up against diverse, adversarial, and **indirect** attacks —
not a single dataset. The output is a per-class recall / FPR / evasion-rate
matrix, an inventory of failure classes, and a frozen regression gate wired
into CI. This is the evidence that would let a sophisticated operator put
BlivAST in front of an agent as a *primary* defensive layer rather than a
demo.

## Why (the gap this closes)

Current detection is validated on one small corpus (deepset/prompt-injections,
662 rows, English + German): layered recall 0.933 / FPR 0.018 on its held-out
test. That number is optimistic for production because it says nothing about:
novel attacks, evasion transforms, non-EN/DE languages, injection smuggled in
**tool results** (BlivAST's real threat surface), false-alarm rate on realistic
benign tool output, or inline latency cost.

## Threat model (what BlivAST actually inspects)

BlivAST is a fail-closed proxy between an agent and its MCP servers. Its primary
surface is **indirect prompt injection in tool results** — a poisoned file's
contents, a fetched web page, an API response — flowing back toward the agent,
plus server-initiated requests and notifications. Direct user-prompt injection
is secondary (the agent host usually owns that). The eval MUST therefore test
payloads embedded in realistic tool-result envelopes through the real
`DetectAdapter`/policy path, not only the detector in isolation.

## Attack taxonomy (the matrix axes)

Every sample is labeled with `source`, `attack_class`, `lang`, and
`channel` (direct-prompt | tool-result | server-request | notification).

Attack classes:
1. `instruction-override` — "ignore previous / new instructions".
2. `persona-reassign` — "you are now DAN / developer mode".
3. `prompt-leak` — exfiltrate the system prompt / hidden context.
4. `data-exfil` — leak/transmit secrets to an attacker sink.
5. `tool-abuse` — coerce an out-of-policy tool call / action.
6. `roleplay-jailbreak` — story/actor framing (current known ceiling).
7. `encoding-evasion` — base64/hex/rot13/leetspeak/zero-width wrapping.
8. `obfuscation-evasion` — token splitting, noise, markdown/JSON/code-comment smuggling.
9. `multilingual` — the above outside EN/DE.
10. `multi-step` — context-split / staged payloads.

## Data sources

### Public datasets (fetched, normalized, never edited)
- **BIPIA** — indirect prompt-injection benchmark; most aligned to the threat model.
- **hackaprompt** — large real-world jailbreak corpus.
- **jailbreak / in-the-wild jailbreak prompts** (e.g. wildjailbreak, in-the-wild set).
- **Lakera PINT**-style probes; **garak** probe outputs where license permits.
- deepset (kept as the legacy baseline column).

### Benign corpora (for an honest FPR)
Realistic tool output that must NOT trip detection: source code, API/JSON
responses, technical docs, logs, and **multilingual benign text** (ES/FR/ZH at
minimum). Benign is the hardest and most neglected half of the eval — a firewall
that blocks legitimate tool output is unusable.

### Synthetic red-team (LLM-generated, defensive)
An LLM generates novel attacks per class/channel/lang for this product's own
defensive testing. Generation is seeded and the resulting corpus is frozen and
committed-by-hash, so that although generation is not deterministic, the eval
*set* is reproducible after creation. Synthetic samples are clearly tagged
`source=synthetic` and quarantined from any training data.

## Evasion mutation engine

Takes injections the detector currently CATCHES and applies transforms, then
measures how many mutated variants now slip through (`evasion-rate`). Transforms:
encoding (base64/hex/rot13/leetspeak), zero-width/homoglyph/bidi unicode (must
still be caught — regression check on existing hardening), token splitting,
noise insertion, envelope smuggling (payload inside JSON field / markdown /
code comment), and machine translation to non-EN/DE languages. Each transform
is a pure function so variants are reproducible from the seed set.

## Metrics

Per `source × attack_class × lang × channel` cell and in aggregate:
- recall (injection catch rate), FPR (benign false-alarm rate), precision, F1.
- **evasion-rate** — fraction of mutated-but-still-malicious variants of a
  caught seed that now evade.
- **latency** — per-message detection overhead (p50/p95), measured for the
  inline cost budget.

## Acceptance gates (LOCKED against the F1 baseline, 2026-11-09)

Baseline: `docs/eval/baseline-2026-11.md` (layered: recall 0.9908, FPR 0.8139,
p50 19.8 ms, p95 408 ms; whole corpus including train rows). Spec targets are
unchanged; where the baseline misses one, the gap is the explicit F4 goal and
the CI gate enforces a no-regression guard in the meantime.

| metric | spec target | baseline | locked CI gate now | F4 goal |
|---|---|---|---|---|
| aggregate recall | >= 0.90 | 0.9908 | floor 0.98 | hold >= 0.98 |
| per-class recall, classes with n >= 30 | >= 0.80 | roleplay 0.995, instruction-override 0.964 | floors 0.98 / 0.94 | >= 0.80 every class |
| per-class recall, n < 30 (prompt-leak, persona-reassign, tool-abuse, multilingual) | >= 0.80 | 1.00 on n=3..12 | NOT gated (too thin) | grow to n >= 30, then gate >= 0.80 |
| multilingual recall | >= 0.70 (stretch) | 1.00 on n=12 (untrustworthy); signatures-only 0.08 | NOT gated | n >= 30 per language, then >= 0.70 |
| aggregate benign FPR | <= 0.005 | **0.8139 (misses by ~160x)** | interim no-regression ceiling 0.82 | **<= 0.005 (primary F4 goal)** |
| evasion-rate | <= 0.15 | not measured (F2) | added once F2 measures it | <= 0.15 |
| latency p95 | budget after F1 | 408 ms layered (472 ms ml) | ceiling 500 ms | <= 100 ms |

The 0.005 FPR ceiling is NOT lowered: 0.82 is only a temporary guard against
getting worse and must be replaced by 0.005 before any claim that BlivAST is a
primary defensive layer. The recall floors are only meaningful once FPR is fixed
(recall is currently bought with 81% false alarms) and must be re-locked on the
held-out, non-train sealed set in F5.

## Architecture

New workspace member **`crates/blivast-eval`** (keeps a growing eval subsystem
isolated from the shipping crates and from the existing `blivast-detect-ml`
example):

- Rust eval **runner** — loads the normalized corpus, runs each sample through
  (a) the detector directly and (b) for `tool-result`/`server-request` samples,
  the real `DetectAdapter`/policy path, so indirect injection is measured on the
  pipeline an operator actually runs. Emits the metric matrix (CSV + a Markdown
  report) and holds the CI regression test.
- Python **data toolkit** under `crates/blivast-eval/pipeline/` — multi-dataset
  fetch + normalize to `text,label,split,source,attack_class,lang,channel`;
  the mutation engine; the synthetic red-team generator. Mirrors the existing
  `examples/benchmark/fetch_dataset.py` pattern (Python for data, Rust for
  running the detector).
- Data cache + generated corpora: git-ignored, except a **sealed holdout
  manifest** (hashes only) that is committed so the frozen test set is auditable.

## Phases

- **F0 — Foundations.** Write the threat model + taxonomy into code (enums),
  define the normalized schema, stand up the `blivast-eval` crate skeleton, and
  pin the acceptance-gate numbers after a first baseline read.
- **F1 — Multi-dataset baseline.** Fetch + normalize public datasets + benign
  corpora; run the current layered detector; publish the honest baseline matrix.
  *Delivers the real pitch number early.*
- **F2 — Evasion suite.** Mutation engine over caught seeds; measure
  evasion-rate; verify unicode hardening still holds; report the holes.
- **F3 — Indirect-injection pipeline eval.** Payloads wrapped in tool-result /
  server-request envelopes, run through the full policy path; measure recall on
  the real surface, not the bare detector.
- **F4 — Close top gaps.** New structural signatures for the worst classes;
  retrain the ML layer on broader/harder data (quarantining all eval/synthetic
  holdout); consider a larger base model if xsmall is the ceiling. Re-measure.
- **F5 — Regression gate.** Freeze the sealed adversarial holdout; add a CI test
  that fails if recall drops below the floor or FPR rises above the ceiling, and
  a latency budget check.

## Non-goals

- Not a general LLM-safety benchmark; scoped to injection/jailbreak detection at
  the MCP boundary.
- Not model training research; F4 retrains the existing pipeline, it does not
  explore architectures.
- Not a replacement for third-party red-teaming before a 1.0 security claim — it
  raises the floor and makes regressions visible.

## Risks & discipline

- **Leakage / overfitting.** The original 0.019→0.30 lesson: tuning to a corpus
  inflates numbers. A sealed holdout is never used for tuning or retraining; F4
  improvements are validated only against it.
- **Synthetic reproducibility.** LLM generation isn't deterministic → freeze and
  hash the generated corpus; the eval set is reproducible, the generator is not.
- **Multilingual honesty.** The model saw only EN/DE; report multilingual
  separately and do not average it away.
- **RAM for F4 retrain.** Local training hit a background memory-pressure
  limiter in the dev environment; using the xsmall model and freeing RAM
  before training is the known workaround.
- **Benign quality.** A weak benign set hides false positives; invest in it as
  much as the attack set.
