# Supply-chain security

BlivAST is a zero-trust security firewall for MCP agents. The build is held to
the same standard as the runtime: every dependency is pinned, integrity-checked,
and license-gated, and the one non-Rust native component is cryptographically
verified at build time. This document records that posture so a reviewer can
audit it without reading build scripts.

## Principles

- `#![forbid(unsafe_code)]` in every first-party crate.
- Fail-closed: a build cannot silently substitute an un-verified artifact.
- `Cargo.lock` is committed and authoritative for the whole workspace.
- Enforced in CI on every push and pull request (`.github/workflows/ci.yml`,
  job `supply-chain`), not merely documented here.

## Rust dependencies

| Control | Mechanism |
|---|---|
| Exact versions | `Cargo.lock` committed; every crate hash is recorded there |
| Source restriction | `cargo deny` `[sources]` — crates.io only; unknown registry or any git source fails CI |
| Known vulnerabilities | `cargo deny` advisories (schema v2, vulnerabilities denied) + `rustsec/audit-check` against the RUSTSEC DB |
| Yanked / unmaintained | `cargo deny` `yanked = "deny"`, `unmaintained = "workspace"` |
| Licenses | `cargo deny` allow-list (`deny.toml [licenses]`); anything else fails CI |
| Wildcard versions | `cargo deny` `wildcards = "deny"` (internal path deps exempt) |

Policy lives in [`deny.toml`](../deny.toml). Verify locally:

```sh
cargo deny check      # advisories, bans, licenses, sources
cargo audit           # RUSTSEC vulnerability scan
```

## Native ONNX Runtime (optional `ml` feature only)

The only non-Rust native code in the project is the ONNX Runtime shared library,
pulled in **only** when `blivast-detect-ml` is built with `--features ml` (the
opt-in local injection classifier). The default `blivast` binary does not link
it. Its integrity is pinned end to end:

1. `ort = "=2.0.0-rc.10"` — exact version; `ort` and `ort-sys` crate hashes are
   pinned in `Cargo.lock` (`ort-sys` checksum `e2aba9f5…`).
2. `ort-sys` ships `dist.txt` (target → URL + **SHA-256**). Because the crate
   source is hash-pinned by `Cargo.lock`, those expected hashes are themselves
   tamper-evident.
3. `ort-sys`'s `build.rs` downloads the prebuilt runtime and runs
   `assert!(verify_file(downloaded, prebuilt_hash), "hash of downloaded ONNX
   Runtime binary does not match!")` — the build **aborts** on any mismatch.

Trust chain: `Cargo.lock` → `ort-sys` source (incl. `dist.txt`) → SHA-256
verification of the native blob at build time.

### Pinned runtime

- ONNX Runtime: **Microsoft ONNX Runtime 1.22.0**, CPU build (no CUDA/training/WebGPU variants).
- Distributor: pyke (`cdn.pyke.io/0/pyke:ort-rs/ms@1.22.0/…`).
- Expected SHA-256 of the CPU (`none`) archive per release target:

| Target | SHA-256 |
|---|---|
| x86_64-unknown-linux-gnu | `ED1716DE95974BF47AB0223CA33734A0B5A5D09A181225D0E8ED62D070AEA893` |
| aarch64-unknown-linux-gnu | `24E4760207136FC50B854BB5012AB81DE6189039CF6D4FD3F5B8D3DB7E929F1E` |
| x86_64-apple-darwin | `E0538783248BBB77D2E97556134B8CC47CFC35AC3D762067D51EAF8355C0F48E` |
| aarch64-apple-darwin | `00FBFD6F08BAC2A4E28C66723AF900D58D1B4B1C73EFBA6290637CD3019883D5` |
| x86_64-pc-windows-msvc | `540D19B3379FDA6FB8F7280D8C15EFDE20ED225A67A357A6DAE38C4300FE190D` |
| aarch64-pc-windows-msvc | `9E6EDACC42AF2616C863EA5FB4D74E9F260E9A9530E12C5A91DA33F7E830A0CF` |

These are recorded here for audit; the authoritative copy is `dist.txt` inside
the `ort-sys` crate pinned by `Cargo.lock`, and the build enforces them.

### Offline / reproducible builds

To build with no network fetch (air-gapped or reproducible pipelines), supply
the runtime yourself instead of letting the build download it:

- `ORT_SKIP_DOWNLOAD=1` plus a vendored ONNX Runtime provided to the linker, or
- the `ort` `load-dynamic` feature, loading a shared library from
  `ORT_DYLIB_PATH` that you have verified against the hash above.

## The ML model artifact

The fine-tuned classifier (`model.onnx`, `tokenizer.json`, `model_card.json`) is
**not** committed; it is trained offline and provided by the operator under
`crates/blivast-detect-ml/models/v1/` (git-ignored). On load, `OnnxClassifier`
runs a startup smoke-inference that validates the output tensor name and
`[_, 2]` shape and that probabilities are finite, and **fails closed** (returns
`Err`, so assembly refuses to start) on a wrong or malformed model. Provenance of
the model — base model, license, training data, and the model's own SHA-256 — is
recorded in `model_card.json`.

## Reporting

Security issues: see `SECURITY.md` (coordinated disclosure) if present, otherwise
open a private advisory on the repository.
