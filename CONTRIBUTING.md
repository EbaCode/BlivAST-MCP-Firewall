# Contributing to BlivAST

Thanks for considering a contribution. BlivAST is a security tool, so the
bar for merged code is correctness and test coverage, not speed.

## Before you start

- For a non-trivial change (new interceptor, new transport, anything that
  touches the fail-closed path), open an issue first describing what you
  want to do and why. Small fixes (typos, docs, a clearly-scoped bug fix)
  can go straight to a PR.
- Found a vulnerability? Don't open an issue or PR — see
  [SECURITY.md](SECURITY.md) instead.

## Development setup

```sh
git clone https://github.com/EbaCode/BlivAST-MCP-Firewall.git
cd BlivAST-MCP-Firewall
cargo build --release
cargo test --workspace
```

Requires a stable Rust toolchain. `data/corpus.csv` (a licensed dataset) is
not included; the test suite works without it, falling back to the
synthetic-only corpus under `pipeline/synth/`.

## Before opening a PR

```sh
cargo fmt --all --check
cargo clippy --workspace --exclude blivast-detect-ml --all-targets -- -D warnings
cargo test --workspace --exclude blivast-detect-ml
cargo test -p blivast-eval --test gate -- --nocapture
```

(`blivast-detect-ml` pulls in `ort`/ONNX Runtime and is checked separately —
run `cargo clippy -p blivast-detect-ml --all-targets -- -D warnings` and
`cargo test -p blivast-detect-ml` if you touched that crate.)

## What makes a PR mergeable

- **Fail-closed, always.** Any new interceptor or code path that can error
  must block and audit on that error, never silently forward.
- **No `unsafe`.** The workspace is `#![forbid(unsafe_code)]`; a PR that
  needs it needs a very good reason and a design discussion first.
- **Tests for the behavior you added**, not just the happy path — include
  the case your change is supposed to block or allow.
- **No new runtime dependency** without a reason in the PR description;
  `cargo deny check` must stay clean.

## Commit messages

Plain, descriptive, present tense (`fix: ...`, `feat: ...`, `docs: ...`).
No AI attribution trailers of any kind.

## Code of Conduct

Participation in this project is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md).
