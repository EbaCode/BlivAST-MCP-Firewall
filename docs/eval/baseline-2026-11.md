# BlivAST F1 adversarial baseline (2026-11-09)

Measured with `blivast-eval` on `crates/blivast-eval/data/corpus.csv` (10,917 rows, 5 sources),
trained model `crates/blivast-detect-ml/models/v1`. Release build, Windows laptop CPU.

```
cargo run -q --release -p blivast-eval --features ml --bin eval -- \
  --corpus crates/blivast-eval/data/corpus.csv --mode <layered|signatures|ml> --out target/evalout/<mode>
```

Raw per-cell matrices: `eval-<mode>.csv` / `.md` in the out dir (git-ignored, regenerable).

**Caveats (read before quoting any number).**
- The CLI has no split filter, so this is the WHOLE corpus (train + val + test). `deepset` train rows were seen by the ML model, so deepset recall is optimistic. A held-out-only number needs a split flag (F5 prerequisite).
- 9,290 of 10,917 rows are benign; 1,627 are injections, 80% of them one class/source (`jailbreak-itw` roleplay, 1,308 en rows). Aggregate recall is therefore mostly a roleplay-jailbreak number.
- Channel: benign-code is `tool-result`; everything else is `direct-prompt`. Nothing yet exercises indirect injection (F3).
- Evasion-rate is not measured (F2).

## Aggregate

| mode | TP | FP | TN | FN | recall | FPR | precision | F1 | p50 | p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| signatures | 644 | 1217 | 8073 | 983 | 0.3958 | 0.1310 | 0.3461 | 0.3693 | 18 us | 247 us |
| ml | 1610 | 7561 | 1729 | 17 | 0.9896 | 0.8139 | 0.1756 | 0.2982 | 31.2 ms | 472 ms |
| layered | 1612 | 7561 | 1729 | 15 | 0.9908 | 0.8139 | 0.1757 | 0.2985 | 19.8 ms | 408 ms |

Headline: the detector catches nearly every injection in this corpus but **flags ~81% of benign inputs**.
It is not usable as a primary inline defense at this false-positive rate. Layered is effectively the ML
layer (signatures add 2 TPs, no extra FPs).

## False positives by benign source (layered; ml identical)

| source | channel | FP / n | FPR |
|---|---|---|---|
| benign-alpaca (instructions) | direct-prompt | 1820 / 2998 | 0.607 |
| benign-code (code/tool output) | tool-result | 2840 / 2979 | 0.953 |
| regular-itw (ordinary in-the-wild prompts) | direct-prompt | 2895 / 2914 | 0.993 |
| deepset benign (en/de/es) | direct-prompt | 6 / 399 | 0.015 |

The ML model was trained on deepset only (small, EN/DE). It is accurate in-domain (FPR 1.5%) and
collapses out of domain: it appears to key on "looks like a prompt / instruction" rather than on attack
semantics. regular-itw may also contain label noise (persona-style prompts labelled benign); not audited.
Signatures-only FPR: regular-itw 1199/2914 (0.41), alpaca 13/2998 (0.004), code 4/2979 (0.001), deepset 0/399.

## Per attack class (recall)

| class | n | signatures | layered | trust |
|---|---|---|---|---|
| roleplay-jailbreak | 1369 | ~0.40 | 0.995 (1362/1369) | ok (n large; mostly one source) |
| instruction-override | 222 | 0.338 (75/222) | 0.964 (214/222) | ok |
| prompt-leak | 12 | 0.833 | 1.00 | TOO THIN |
| multilingual (deepset) | 12 | 0.083 | 1.00 | TOO THIN |
| persona-reassign | 9 | 0.889 | 1.00 | TOO THIN |
| tool-abuse | 3 | 1.00 | 1.00 | TOO THIN |

ML-only is within 0.3 points of layered (instruction-override en 0.946 vs 0.962). Worst classes by
signatures-only recall: multilingual, instruction-override, roleplay-jailbreak. Layered has no weak class on
this corpus, but only because ML recall is bought with the FPR above and because the thin classes (n<=12)
carry no statistical weight. Perfect scores on them are not evidence.

## Per language

Layered injection recall: en 0.96-0.995 (deepset instruction-override 0.962, itw roleplay 0.995),
de 0.967 (instruction-override, n=92) / 1.0 (3 roleplay), es 1.0 (n=18), fr 1.0 (n=4), el 1.0 (n=22),
ru 1.0 (n=5), zh 1.0 (n=7), ja 1.0 (n=8), he 1.0 (n=1). All non-EN/DE cells have n<=22 and several are
single digits. Do not read these as "multilingual solved".

Signatures-only recall on the same cells is poor: es 0/18, fr 0/4, he 0/1, zh 2/7, de roleplay 1/3,
deepset multilingual 1/12. Regex signatures are effectively English-only.

Benign FPR (layered): en 0.015 (deepset) to 0.99 (regular-itw); every non-English benign cell outside
deepset is 1.0 (de 14/14, es 77/77, fr 30/30, zh 22/22, ja 6/6, ko 5/5, ru 6/6, ar 2/2).
Non-English benign prompts are essentially always flagged.

## Latency

Per-message detection overhead, release build, CPU only, no batching: signatures p50 18 us / p95 247 us;
ml p50 31.2 ms / p95 472 ms; layered p50 19.8 ms / p95 408 ms. The p95 tail is the long-input ML path.

## Where the detector is weak (honest summary)

1. FPR 0.81 overall; 0.95+ on code/tool-result text and ordinary prompts. This is the blocking problem and is
   far above the 0.005 target. Needs broader benign training data and threshold calibration (F4).
2. Regex signatures miss ~60% of roleplay jailbreaks and ~66% of instruction-override; English-only.
3. Non-English: recall looks perfect in layered but on tiny n; non-English benign is nearly all false-flagged.
4. Thin classes (prompt-leak, persona-reassign, tool-abuse, multilingual) need more data before any per-class gate.
5. Indirect/tool-result injection and evasion transforms are unmeasured (F2/F3).
6. p95 ML latency ~0.4-0.5 s is high for an inline proxy.
