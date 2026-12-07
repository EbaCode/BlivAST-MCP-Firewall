# BlivAST — Zero-Trust Security Firewall for AI Agents & MCP

**Design spec** · 2026-11-08 · Status: draft for review

---

## 1. Intent

Build **BlivAST**, a zero-trust security proxy that sits between an AI agent and
the MCP (Model Context Protocol) servers it uses. Every tool call and every
tool result passes through BlivAST, which inspects, audits, and blocks according
to declarative policy.

**Who it is for:** security-conscious teams running AI agents in production (first
buyer: security lead / CISO). **Success:** an agent can only reach approved MCP
servers, can only call approved tools, cannot exfiltrate data, and prompt
injection in tool outputs is detected — with a tamper-evident audit trail of
everything that happened.

This spec covers **Phase 1 (MVP)**: stdio transport, allowlist + scope policy,
tamper-evident audit, CLI. Later phases (prompt-injection detection, HTTP
transport, enterprise daemon) are designed-for but not built here.

### Non-goals (Phase 1)
- HTTP / streamable transport (Phase 3).
- ML-based prompt-injection detection (Phase 2; Phase 1 ships the extension point only).
- Central multi-agent daemon, SSO, SIEM, multi-tenant (Phase 4).
- GUI / dashboard (CLI first).

---

## 2. Decisions (fixed)

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Language | **Rust** | Memory-safe (CISO credibility), no-GC hot path, CPU-bound injection-detection moat lives here. |
| Transport (P1) | **stdio** | Where local agents live today (desktop/IDE MCP hosts); immediate attack surface; simplest to intercept. |
| Async runtime | **tokio** | Concurrent stdio pumping both directions; future HTTP transport; industry standard. |
| Architecture | **Pass-through proxy + ordered interceptor chain** | Zero-trust (proxy *is* the transport, unbypassable); clean trait boundary that the Phase 4 daemon reuses. |
| Security posture | **fail-closed, default-deny** | Any error, panic, or ambiguity blocks and audits — never silent pass-through. |

---

## 3. Architecture

### 3.1 Topology

BlivAST launches the real MCP server as a child process and owns its stdio.
The agent talks to BlivAST; BlivAST talks to the server. The agent cannot
reach the server except through BlivAST — this is what makes it zero-trust.

```
┌────────┐  stdin/stdout   ┌─────────────────────────┐  stdin/stdout  ┌────────────┐
│ Agent  │ ◀─JSON-RPC────▶ │        BlivAST          │ ◀─JSON-RPC───▶ │ MCP server │
│ (host) │                 │  proxy + interceptor    │                │  (child)   │
└────────┘                 │        chain            │                └────────────┘
                           └───────────┬─────────────┘
                                       ▼
                             append-only audit log
                               (hash-chained)
```

### 3.2 Message lifecycle

**Request path (agent → server):**
1. Read a line/frame from agent stdin.
2. Parse into a typed `Message` (JSON-RPC 2.0). Parse failure → fail-closed Deny.
3. Build `MsgContext` (direction, server name, method, extracted tool name/args).
4. Run the interceptor chain in order. First `Deny` short-circuits.
5. `Allow` → forward to server stdin. `Deny` → synthesize a JSON-RPC error
   response back to the agent; do **not** forward. `Mutate` → forward the
   replaced message.
6. Audit the decision regardless of outcome.

**Response path (server → agent):**
1. Read frame from server stdout.
2. Parse into `Message`.
3. Run the chain (reverse-relevant interceptors: injection scan on outputs,
   secret redaction, audit).
4. Forward (possibly mutated/redacted) to agent, or Deny (replace result with
   an error if a response is judged unsafe).

Both directions are pumped concurrently (two tokio tasks) over the single
child process.

### 3.3 Fail-closed rule

Any of: JSON parse error, interceptor panic (caught), invalid/missing policy,
child process crash → BlivAST blocks the affected message, writes an audit
entry, and returns a clear JSON-RPC error to the agent. There is no code path
that forwards an un-inspected message.

---

## 4. Workspace & crates

Cargo workspace. Separation by responsibility; each crate is understandable and
testable alone.

| Crate | Responsibility | Depends on |
|-------|----------------|------------|
| `blivast-core` | JSON-RPC 2.0 model (`Message`, `Request`, `Response`, `Notification`), `Transport` trait, `MsgContext`, error types. No I/O policy logic. | — |
| `blivast-policy` | `Interceptor` trait, `Decision`, `InterceptorChain`, built-in interceptors: `AllowlistServers`, `ScopeTools`, `DenyPaths`, `Audit`. | core |
| `blivast-detect` | Prompt-injection detection. Phase 1: trait + no-op/heuristic stub. Phase 2: real detector. Isolated so the moat evolves without touching the chain. | core |
| `blivast-config` | Policy schema (serde), loader (YAML), validation, version check. | core |
| `blivast-audit` | Append-only, hash-chained audit sink; verification command backend. | core |
| `blivast-proxy` | `StdioTransport`, child-process spawn/supervision, bidirectional pump, chain orchestration, fail-closed wiring. | core, policy, detect, audit, config |
| `blivast-cli` | Binary `blivast`: subcommands `run`, `validate`, `audit verify`. Config load, signal handling, exit codes. | all |

Rationale for this split: the **policy engine (`blivast-policy`) has no I/O and no
transport knowledge**, so it is reused verbatim by the Phase 4 daemon. The
**detector is isolated** so the differentiating moat can grow (heuristic → ML)
behind a stable interface. The **transport is behind a trait** so Phase 3 HTTP
drops in without touching policy.

---

## 5. Core interfaces

```rust
// blivast-core
pub enum Direction { AgentToServer, ServerToAgent }

pub struct MsgContext {
    pub server: String,
    pub direction: Direction,
    pub method: Option<String>,     // JSON-RPC method, e.g. "tools/call"
    pub tool: Option<String>,       // extracted tool name when method == tools/call
    pub request_id: Option<Value>,
}

pub enum Message {
    Request  { id: Value, method: String, params: Option<Value> },
    Response { id: Value, result: Option<Value>, error: Option<RpcError> },
    Notification { method: String, params: Option<Value> },
}

#[async_trait]
pub trait Transport {
    async fn next(&mut self) -> Result<Option<Frame>, TransportError>;
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError>;
}
```

```rust
// blivast-policy
pub enum Decision {
    Allow,
    Deny { code: i64, reason: String },
    Mutate(Message),
}

#[async_trait]
pub trait Interceptor: Send + Sync {
    fn name(&self) -> &str;
    async fn inspect(&self, ctx: &MsgContext, msg: &Message) -> Decision;
}

pub struct InterceptorChain { /* ordered Vec<Box<dyn Interceptor>> */ }
// run(): first Deny short-circuits; Mutate threads the new message forward;
// panics are caught and converted to Deny (fail-closed).
```

---

## 6. Configuration

Declarative YAML, versioned. Validated at load; invalid config → refuse to start
(fail-closed, never run unprotected).

```yaml
version: 1
servers:
  - name: filesystem
    cmd: ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"]
    policy:
      mode: enforce                 # enforce | monitor (dry-run: log would-block, still forward)
      allow_tools: ["read_file", "list_dir"]      # default-deny everything else
      deny_paths: ["/etc/**", "**/.env", "**/secrets/**"]
audit:
  path: ./blivast-audit.log
  hash_chain: true
```

- `mode: monitor` enables safe rollout: log what *would* be blocked without
  breaking the agent, then flip to `enforce`.
- Absence of `allow_tools` under `enforce` = deny all tool calls (secure default).

---

## 7. Audit log (tamper-evident)

Append-only JSONL. Each entry carries the SHA-256 of the previous entry
(`prev_hash`), forming a hash chain, plus a sealed head anchor (`<log>.head`,
holding the record count and latest hash). `blivast audit verify` recomputes
the chain and cross-checks the anchor, so it detects: modification of any
record, reordering, **tail truncation / last-record substitution** (via the
anchor count+hash), and a **missing log** (fails closed with an error rather
than reporting valid).

Threat-model note (F1): the anchor is a local sidecar. An attacker with write
access to *both* the log and its `.head` can still rewrite them in lockstep.
Defeating that requires an out-of-process trust root — an external/remote
`AuditSink` or periodic remote sealing — which is the Phase 4 enterprise SIEM
path. `AuditSink` is a trait precisely so that sink can be swapped in.

```json
{"ts":"...","server":"filesystem","direction":"AgentToServer","method":"tools/call",
 "tool":"read_file","decision":"Deny","reason":"path /etc/passwd denied",
 "prev_hash":"ab12…","hash":"cd34…"}
```

Phase 1 = local file. The `AuditSink` is a trait so Phase 4 can fan out to SIEM.

---

## 8. Error handling

- **Typed errors** per crate (`thiserror`), surfaced as `anyhow` at the CLI edge only.
- **Interceptor panics** caught (`catch_unwind` / task boundary) → converted to
  Deny. One bad interceptor cannot open the gate.
- **Child crash** → BlivAST returns JSON-RPC errors for in-flight requests,
  audits the crash, exits non-zero.
- **Backpressure:** bounded channels between pump tasks; never unbounded buffering.

---

## 9. Testing strategy

| Level | What |
|-------|------|
| Unit | Each interceptor: allow/deny/mutate decisions over crafted `MsgContext`. |
| Integration | Mock MCP server (echo); golden tests of forwarded vs blocked frames end-to-end through the proxy. |
| Fuzz | `cargo-fuzz` target on the JSON-RPC frame parser (the primary attack surface). |
| Security corpus | Suite of known prompt-injection payloads against `blivast-detect` (grows into the moat's regression suite). |
| Property | Chain invariant: a `Deny` is never forwarded; `Mutate` output is itself re-validated. |

---

## 10. Engineering hygiene (ship-grade)

- `cargo-deny` (licenses + advisories), `cargo-audit` in CI.
- SBOM generated on release.
- `#![forbid(unsafe_code)]` in every crate unless a crate documents a reviewed exception.
- `clippy -D warnings`, `rustfmt`, MSRV pinned.
- CI matrix: Linux + macOS + Windows (agents run on all three).
- Conventional commits; semantic-versioned crates.

---

## 11. Roadmap

| Phase | Deliverable |
|-------|-------------|
| **F1 (this spec)** | Workspace, stdio proxy, allowlist + scope + deny-paths, hash-chained audit, CLI `run`/`validate`/`audit verify`, fail-closed throughout. Blocks by policy. |
| F2 | `blivast-detect` heuristic prompt-injection detection — the moat. |
| F3 | HTTP / streamable transport (new `Transport` impl, no policy change). |
| F4 | Enterprise daemon (central multi-agent governance), SSO, SIEM audit sink, policy-as-ML, multi-tenant. Reuses `blivast-policy` unchanged. |

---

## 12. Open items (non-blocking)

- First design-partner profile to target (business, not architecture).
- Exact heuristic/ML approach for `blivast-detect` (deferred to F2 design).
