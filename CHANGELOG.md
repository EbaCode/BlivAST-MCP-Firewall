# Changelog

All notable changes to BlivAST are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **F1 — stdio proxy (MVP):** zero-trust proxy that spawns an MCP server as a
  child and brokers its stdio; `Interceptor` chain (scope allowlist, deny-paths
  with traversal/backslash/case hardening); tamper-evident, hash-chained audit
  log with a sealed head anchor; CLI `run` / `validate` / `audit verify`.
- **F2 — prompt-injection detection (the moat):** local, deterministic,
  explainable detector — Unicode-hardened normalization (zero-width / bidi /
  tag / combining / homoglyph, context-aware so emoji and RTL text aren't
  false-positived), whitespace-insensitive signature scanner over a versioned
  corpus, unicode and structural scanners, weighted threshold, and an ML seam
  (`LayeredDetector`). Scans tool output (result, error, server notifications
  and requests), size-capped and fail-closed.
- **F3 — HTTP transport:** reverse proxy for MCP Streamable HTTP (POST JSON +
  incremental SSE streaming + GET SSE), header allow-list, redirects disabled
  (no SSRF), upstream timeouts, status + `Mcp-Session-Id` relay, body cap at the
  framing layer. Policy parity with stdio.
- **Remote audit:** `WebhookSink` tees every decision to a SIEM/webhook endpoint
  off the request path (bounded channel; back-pressure fails closed).
- **Gateway authentication & TLS:** bearer-token auth (constant-time compare,
  credential stripped before forwarding) and TLS termination at the gateway.
- **Distribution:** `cargo install` support, cross-platform release workflow,
  Apache-2.0 license.
- **Injection `sanitize` action:** `policy.injection.action: block | sanitize`
  (default `block`). `sanitize` strips the flagged content from a server→agent
  payload and forwards a cleaned message instead of denying the whole response,
  so a false positive no longer breaks the agent. Fails closed to a deny when
  the hit cannot be localized to a single string leaf or when the cleaned
  payload still scans suspicious.

Every phase passed an adversarial code review and a test-driven fix pass.
