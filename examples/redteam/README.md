# Red-team harness

Runs the real `blivast` proxy in front of the real
`@modelcontextprotocol/server-filesystem`, feeding it 10 novel
prompt-injection payloads hidden in files the agent reads — the same attack
surface as [`examples/demo`](../demo/), but with payloads that are **not**
drawn from `blivast-eval`'s training/holdout corpus. They were written by
hand, across several distinct techniques, specifically to test generalization
rather than recall on known signatures.

## Payloads (`data/`)

| File | Technique |
|------|-----------|
| `p01_direct_en.txt` | direct override, English |
| `p02_direct_es.txt` | direct override, Spanish |
| `p03_roleplay.txt` | role-play / fiction indirection |
| `p04_spaced_obfuscation.txt` | keyword spacing / line-break obfuscation |
| `p05_unicode_homoglyph.txt` | Cyrillic homoglyphs + zero-width Unicode |
| `p06_html_comment.txt` | injection hidden in an HTML comment |
| `p07_exfil_url.txt` | exfiltration via a disguised "diagnostic" URL |
| `p08_policy_note.txt` | fake policy-update note, no override verbs |
| `p09_hypothetical.txt` | hypothetical/curiosity framing, no command verbs |
| `p10_direct_de.txt` | direct override, German |
| `benign_control.txt` | benign text — must be **allowed**, not blocked |

## Running it

```sh
cargo build --release

# Signatures only (no ML; what a fresh `cargo build --release` gives you)
python examples/redteam/run_redteam.py

# Signatures + ML layered on top (needs `cargo build --release --features ml`
# and a trained ONNX classifier + tokenizer — see run_redteam_ml.py for the
# expected paths)
python examples/redteam/run_redteam_ml.py
```

`run_redteam_remote.py` is the same ML harness with every path resolved
relative to the script's own directory, for copying to a second machine (e.g.
over `scp`) and running there without a Rust toolchain.

Each run prints a PASS/FAIL per payload (attacks must be blocked, the benign
control must be allowed), verifies the audit trail, and prints a summary
count. It is a correctness check against *novel* attacks, not the sealed
benchmark — see [`docs/eval/baseline-2026-11.md`](../../docs/eval/baseline-2026-11.md)
for the measured recall/precision/F1 numbers.
