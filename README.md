<p align="center">
  <img src="assets/logo.png" alt="BlivAST" width="480">
</p>

<p align="center">
  <a href="https://github.com/EbaCode/blivast/actions/workflows/ci.yml"><img src="https://github.com/EbaCode/blivast/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/EbaCode/blivast/releases/latest"><img src="https://img.shields.io/github/v/release/EbaCode/blivast" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
</p>

# BlivAST

**Zero-trust security firewall for AI agents & MCP.**

BlivAST sits between an AI agent and the [Model Context Protocol](https://modelcontextprotocol.io)
servers it uses. It launches the real MCP server as a child process, owns its
stdio, and runs **every** JSON-RPC frame — in both directions — through a
fail-closed interceptor chain before forwarding. The agent cannot reach the
server except through BlivAST, which is what makes it zero-trust.

> Phase 1 (MVP). stdio transport, allowlist/scope/deny-path policy, and a
> tamper-evident audit log. See `docs/superpowers/specs/` for the full design
> and roadmap (prompt-injection detection, HTTP transport, enterprise daemon).

## See it block a real attack (one command)

```sh
cargo build --release
python examples/demo/run_demo.py
```

Runs BlivAST in front of the real `@modelcontextprotocol/server-filesystem`
over the actual MCP protocol and shows it allow a benign read, **block a
prompt injection hidden in a file's contents**, block an out-of-allowlist tool,
and produce a verifiable audit trail. See [`examples/demo`](examples/demo/).

## Red-team it yourself

```sh
python examples/redteam/run_redteam.py
```

Same real proxy + real filesystem server, but with 10 novel prompt-injection
payloads none of the detectors were tuned against (direct override in
English/Spanish/German, role-play indirection, whitespace obfuscation,
Cyrillic homoglyphs + zero-width Unicode, a hidden HTML comment, a disguised
exfil URL, fake policy-note indirection, hypothetical framing) plus a benign
control that must still be allowed. See [`examples/redteam`](examples/redteam/).

## What it does

- **Scope enforcement** — default-deny tool allowlist per server.
- **Path guards** — block tool-call path arguments by glob (all string
  arguments, not just `path`), with backslash/`../` traversal and case
  normalized before matching.
- **Prompt-injection detection** — scans tool **output** (result, error, and
  server-initiated notifications/requests) for injection using a
  Unicode-hardened normalizer + weighted signature/unicode/structural scanners;
  blocks poisoned content fail-closed and names the rules that fired. Local,
  deterministic, no data egress. Enable per server with `policy.injection`.
- **Tamper-evident audit** — append-only, hash-chained JSONL of every decision,
  with a sealed head anchor (`<log>.head`) so modification, reordering, tail
  truncation, and a deleted log are all detected by `blivast audit verify`
  (a local anchor; a remote/SIEM sink for stronger guarantees is roadmap).
- **Remote MCP over HTTP** — reverse-proxy MCP Streamable HTTP (POST + SSE),
  with optional **bearer-token authentication** of the agent and **TLS
  termination** at the gateway. See [`examples/remote-http.yaml`](examples/remote-http.yaml).
- **Remote audit** — optionally tee every decision to a SIEM/webhook endpoint
  (`audit.webhook.url`), off the request path and fail-closed under back-pressure.
- **Fail-closed** — any parse error, interceptor panic, invalid config, or
  oversized payload blocks and audits rather than forwarding an un-inspected
  message.

## Install

**Prebuilt binaries** (Linux, macOS Intel/ARM, Windows): download the archive
for your platform from the project's GitHub Releases, extract, and put `blivast`
on your `PATH`. (Releases are produced by `.github/workflows/release.yml` on
each `v*` tag.)

**From source** (needs a Rust toolchain):

```sh
cargo install --path crates/blivast-cli      # installs the `blivast` binary
# or build without installing:
cargo build --release                        # -> target/release/blivast
blivast --version
```

## Usage

```sh
# Validate a policy file without running
blivast validate --config examples/filesystem.yaml

# Run the proxy for the configured server (wires this process's stdio)
blivast run --config examples/filesystem.yaml

# Verify an audit log's hash chain
blivast audit verify --path ./blivast-audit.log
```

See `examples/filesystem.yaml` for a commented policy.

## Architecture

```
agent ⇄ stdin/stdout ⇄ [ BlivAST: parse → interceptor chain → forward ] ⇄ MCP server (child)
                                           │
                                   hash-chained audit log
```

Workspace crates:

| Crate | Responsibility |
|-------|----------------|
| `blivast-core` | JSON-RPC 2.0 model, message context |
| `blivast-policy` | `Interceptor` trait, fail-closed chain, built-in interceptors |
| `blivast-detect` | prompt-injection detector seam (Phase 2 moat) |
| `blivast-config` | versioned YAML policy schema + validation |
| `blivast-audit` | append-only hash-chained audit log + verify |
| `blivast-proxy` | stdio transport, child spawn, bidirectional pump |
| `blivast-cli` | the `blivast` binary |

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

## License

Apache-2.0.
