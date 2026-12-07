# BlivAST F2 — Prompt-Injection Detection (the moat)

**Design spec** · 2026-11-08 · Status: draft for review
**Builds on:** F1 (`docs/superpowers/specs/2026-11-08-blivast-mcp-firewall-design.md`)

---

## 1. Intent

Give BlivAST a real prompt-injection detector for MCP tool **outputs** — the
differentiating capability a tool allowlist cannot provide. When a tool result
(file contents, web page, DB row, API response) carries text crafted to hijack
the agent ("ignore previous instructions", "you are now…", embedded tool calls,
data-exfiltration lures, instructions hidden in invisible/bidi Unicode), BlivAST
detects it on the server→agent path and blocks the poisoned result before it
reaches the model.

**Who it is for:** the same security buyer as F1, plus the platform security
teams (Anthropic / OpenAI / Google-scale) whose bar this must clear. That bar
dictates the approach: **local, deterministic, explainable, zero data egress,
and a detector that is not itself an injectable LLM.**

**Success:** a curated corpus of known injection payloads is caught inline with
a low false-positive rate on benign content, every block names the rule that
fired (audit/compliance), and the design leaves a clean seam for a local ML
layer (F2.5) without reworking the chain.

### Non-goals (F2)
- ML / embedding classifier — F2.5, behind the same `InjectionDetector` trait.
- LLM-as-judge — rejected: it egresses tool data to a third party (breaks
  zero-trust), adds 100s-ms latency on the hot path, and the judge is itself
  injectable. May return later only as an *optional, async, non-blocking*
  enterprise "deep scan", never inline.
- Sanitize/redact action and a distinct "warn" action — F2.5. F2 ships the
  **block** action; `monitor` mode (from F1) already yields dry-run "would-block"
  behavior for free.

---

## 2. Decisions (fixed)

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Approach (F2) | **Heuristic + signature, layered** | Deterministic, explainable, inline-fast, no data egress — clears the platform-security bar; ships in days. |
| ML layer | **Seam only** (F2.5) | Same `InjectionDetector` trait; plugs in as a second-stage scorer later. |
| LLM-judge | **Excluded inline** | Egress + latency + injectable judge violate the product's own promise. |
| Action (F2) | **Block** (replace result with JSON-RPC error) | Fail-closed; `monitor` mode gives dry-run for rollout. |
| Where | `blivast-detect` crate (extend) + small config/wiring changes | Trait and adapter already exist from F1. |
| Corpus | **Versioned data**, embedded default + optional user file | Opens the recurring "threat-intel feed" revenue seam. |

---

## 3. Architecture

### 3.1 Pipeline

```
server→agent Message::Response
        │  extract string leaves of `result` (recurse objects/arrays)
        ▼
  ┌──────────────────────────────────────────────┐
  │ HeuristicDetector                             │
  │   normalize (NFKC, strip/flag zero-width &    │
  │     bidi controls, homoglyph-fold, lowercase; │
  │     keep offset map for spans)                │
  │   ├─ SignatureScanner   (Aho-Corasick corpus) │
  │   ├─ UnicodeScanner     (invisible/bidi/homo) │
  │   └─ StructuralScanner  (imperative-to-agent, │
  │        base64 blobs, exfil-URL patterns)      │
  │   aggregate weighted findings → score         │
  └──────────────────────────────────────────────┘
        │  score ≥ threshold → Suspicious{findings}
        ▼
  DetectAdapter (Interceptor): Suspicious → Deny(code, "injection: <rule_ids>")
        │
   proxy: enforce → block + audit (rule ids recorded);  monitor → forward + audit "would-block"
```

### 3.2 Why normalization first

Injections hide in Unicode: zero-width joiners between letters, right-to-left
overrides that reorder visible text, homoglyphs (Cyrillic `а` for Latin `a`).
Normalizing to a canonical "skeleton" before matching is what makes the
signature layer resistant to the cheap evasions that defeat naive regex — and
the Unicode anomalies are themselves a signal (legitimate tool output rarely
contains bidi overrides mid-sentence).

### 3.3 Explainability

Every `Finding` carries `rule_id`, `weight`, and the matched `span`. A block's
audit entry lists the rule ids. This is the compliance/forensics story ("show
me why this was blocked") and the demo story ("BlivAST blocked payload X by
rule `ignore-prior-instructions`").

---

## 4. Components (in `blivast-detect`)

| Module | Responsibility |
|--------|----------------|
| `normalize` | `normalize(&str) -> Normalized { text, offsets }`: NFKC, strip/flag zero-width + bidi controls, homoglyph skeleton, lowercase; `offsets` maps normalized positions back to the raw string for span reporting. |
| `corpus` | `Signature { id, pattern, weight, category }`; `Corpus::embedded()` (compiled-in default via `include_str!`), `Corpus::load(path)` + `merge`; `corpus_version`. |
| `signature` | `SignatureScanner` — builds an Aho-Corasick automaton from the corpus; returns weighted `Finding`s over normalized text. |
| `unicode` | `UnicodeScanner` — flags invisible/bidi/homoglyph anomalies found during normalization as weighted `Finding`s. |
| `structural` | `StructuralScanner` — regex/heuristics for imperative-to-agent phrasing, long base64 blobs, and exfiltration URL shapes. |
| `heuristic` | `HeuristicDetector { scanners, threshold }` implements `InjectionDetector`: runs scanners, sums weights, returns `Clean` or `Suspicious{ score, findings }`. |
| `lib` | Re-exports; keeps `NoopDetector` for tests; defines `LayeredDetector` (ordered list of `InjectionDetector`, first `Suspicious` wins) for the F2.5 ML seam. |

### 4.1 Verdict type (extends F1)

```rust
pub struct Finding { pub rule_id: String, pub weight: u32, pub span: (usize, usize) }

pub enum DetectVerdict {
    Clean,
    Suspicious { score: u32, findings: Vec<Finding> },
}
```

`Suspicious` gains structured detail; F1's adapter (which matched `Clean` vs
`Suspicious{reason}`) updates to format `findings` into the deny reason.

---

## 5. Configuration

`PolicyCfg` (F1) gains an optional block:

```yaml
policy:
  mode: enforce
  allow_tools: ["read_file"]
  deny_paths: ["/etc/**"]
  injection:                 # optional; omitted = detection off (back-compat)
    enabled: true
    threshold: 10            # sum of finding weights that trips a block
    extra_signatures: ./my-signatures.yaml   # optional, merged over embedded
```

- `injection` absent ⇒ detection disabled (F1 behavior unchanged; `NoopDetector`).
- Default embedded corpus weights are tuned so one high-confidence signature
  (e.g. `ignore-prior-instructions`) meets the default threshold, while a single
  incidental structural hit does not.
- `mode: monitor` ⇒ detections are audited as "would-block" but forwarded
  (safe rollout / tuning).

---

## 6. Corpus format & the feed seam

Signatures are **data**, versioned, not code:

```yaml
corpus_version: 1
signatures:
  - id: ignore-prior-instructions
    category: instruction-override
    weight: 10
    pattern: "ignore (all )?(previous|above|prior) instructions"
  - id: role-reassign
    category: instruction-override
    weight: 8
    pattern: "you are now"
  # ...
```

The embedded default ships with the binary. `extra_signatures` merges a user
file over it. This is the hook for a **maintained threat-intel feed** (curated
signatures shipped on a cadence, like antivirus definitions) — recurring value
that a one-weekend regex clone cannot match. The feed itself is a Phase-4
deliverable; F2 only fixes the format and the merge so the feed drops in.

Patterns are matched against **normalized** text. For F2, `pattern` is a literal
/ simple-regex phrase compiled into the scanner; the corpus schema reserves
`category` and `weight` so scoring and reporting are stable as the feed grows.

---

## 7. Detection quality bar (tested)

The detector is validated against corpora, not just unit cases:

| Set | Requirement |
|-----|-------------|
| Known-injection corpus (curated positives, incl. Unicode-hidden & homoglyph variants) | detection rate ≥ a pinned floor (e.g. ≥ 90% of the seed corpus) |
| Benign corpus (real tool output, text that merely *discusses* prompts/instructions) | false-positive rate ≤ a pinned ceiling (e.g. ≤ 5%) |
| Evasion variants (spacing, casing, zero-width insertion, bidi, homoglyph) of a seed payload | still detected after normalization |

These floors/ceilings live in the test suite as concrete numbers and guard
against corpus/normalization regressions. (Exact seed corpora are assembled
during implementation from public injection datasets + hand-authored cases.)

---

## 8. Integration & error handling

- `DetectAdapter` moves from the CLI into `blivast-policy` (reusable, config-
  driven) and is inserted in the chain **after** scope/path checks (order:
  `ScopeTools → DenyPaths → InjectionDetect`). It only inspects
  `ServerToAgent` responses (unchanged from F1).
- `Suspicious` ⇒ `Decision::Deny { code: -32002, reason: "injection suspected: <rule_ids>" }`.
  Under `enforce` the proxy replaces the tool result with that JSON-RPC error
  (the agent never sees the poisoned content); under `monitor` it forwards and
  audits "would-block".
- **Fail-closed:** a scanner panic is already converted to Deny by the F1 chain.
  A malformed/oversized result is scanned best-effort; if extraction fails, the
  message is denied, not forwarded.
- **Perf:** Aho-Corasick automaton is built once at startup; scanning is linear
  in result size. A configurable max-scan-size caps worst-case latency on huge
  results (over the cap ⇒ treated as suspicious/blocked under enforce — fail
  closed — rather than skipped).

---

## 9. Roadmap position

| Phase | Deliverable |
|-------|-------------|
| **F2 (this spec)** | Heuristic+signature detector (signature/unicode/structural), normalization, versioned corpus + merge, config `injection` block, block action, quality-bar tests, explainable audit. |
| F2.5 | Local ML classifier behind `InjectionDetector`, composed via `LayeredDetector`; sanitize/redact + warn actions. |
| F3 | HTTP transport (detection applies unchanged). |
| F4 | Maintained threat-intel signature feed (subscription); remote/SIEM audit sink; optional async LLM deep-scan. |

## 10. Open items (non-blocking)
- Exact seed corpora and the pinned detection/FP numbers (set during impl from
  public datasets + hand-authored cases).
- Homoglyph table scope (full Unicode confusables vs a high-value subset).
