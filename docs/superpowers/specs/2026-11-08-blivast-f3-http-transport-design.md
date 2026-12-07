# BlivAST F3 — HTTP (Streamable HTTP) Transport

**Design spec** · 2026-11-08 · Status: draft for review
**Builds on:** F1 (stdio proxy), F2 (injection detection)

---

## 1. Intent

Let BlivAST guard **remote / hosted MCP servers** that speak MCP over HTTP, not
just local stdio servers. BlivAST becomes a reverse proxy for the MCP
**Streamable HTTP** transport: the agent points its MCP client at BlivAST's
URL, BlivAST forwards to the real upstream MCP endpoint, and every JSON-RPC
message in both directions runs through the **same interceptor chain** (scope,
deny-paths, injection detection, audit) that F1/F2 already provide.

**Who it is for:** buyers whose agents use hosted MCP servers (the HTTP half of
the market F1 couldn't reach). **Success:** an agent configured against
BlivAST's URL reaches the upstream only through BlivAST; disallowed tools and
injected tool output are blocked identically to stdio; the audit trail is the
same; and nothing in `blivast-core/policy/detect/audit` had to change.

### Non-goals (F3)
- Legacy "HTTP+SSE" transport (deprecated by MCP) — only modern Streamable HTTP.
- TLS termination at BlivAST (run behind a TLS-terminating proxy, or bind
  localhost). Upstream TLS is honored by the client.
- Auth/authz of the agent to BlivAST (network-scoped for F3; enterprise authn
  is F4). Upstream auth headers are passed through.
- Load balancing / multiple upstreams per listener.

---

## 2. Decisions (fixed)

| Decision | Choice | Rationale |
|----------|--------|-----------|
| Transport | **MCP Streamable HTTP** (2025-03-26+) | Current spec; single endpoint, POST + optional SSE. |
| Shape | **Reverse proxy** (bind `listen`, forward to `url`) | Same zero-trust property as stdio: BlivAST *is* the path. |
| Server stack | **axum** | Mature, tokio-native, streaming bodies. |
| Upstream client | **reqwest** | Streaming responses, TLS, header control. |
| Interception | Reuse `InterceptorChain` on each JSON-RPC message parsed from bodies/SSE events | Policy/detect/audit are transport-agnostic (operate on `Message`). |
| Posture | **fail-closed** | Parse/scan failure, over-cap body, upstream error ⇒ JSON-RPC error, never blind pass-through. |
| New code | New crate `blivast-http`; `core/policy/detect/audit` unchanged | Keeps the transport seam clean; the Phase-4 daemon reuses the same chain. |

---

## 3. Architecture

### 3.1 Topology

```
        HTTP (Streamable)                         HTTP (Streamable)
┌────────┐   POST /mcp    ┌──────────────────────┐   POST {url}   ┌──────────────┐
│ Agent  │ ─────────────▶ │       BlivAST        │ ─────────────▶ │  upstream    │
│ MCP    │ ◀───────────── │  HTTP gateway +      │ ◀───────────── │  MCP server  │
│ client │  JSON / SSE    │  interceptor chain   │   JSON / SSE   │  (remote)    │
└────────┘                └──────────┬───────────┘                └──────────────┘
                                     ▼
                           hash-chained audit log
```

The agent connects to BlivAST's `listen` address; BlivAST relays to the
configured upstream `url`. The agent cannot reach the upstream except through
BlivAST — the zero-trust property holds exactly as for stdio.

### 3.2 Request path (agent → upstream)

1. Agent `POST`s a JSON-RPC message (or batch) to BlivAST's `/` (the MCP
   endpoint). BlivAST reads the body with a size cap.
2. Parse each JSON-RPC message. Build `MsgContext{ direction: AgentToServer }`.
3. Run the interceptor chain. First `Deny` ⇒ respond to the agent with a
   JSON-RPC error (HTTP 200, error body) and **do not** forward.
4. `Allow`/`Mutate` ⇒ forward (the possibly-mutated) body to the upstream `url`
   via reqwest, copying through relevant headers (`Mcp-Session-Id`,
   `MCP-Protocol-Version`, `Authorization`, `Content-Type`, `Accept`).

### 3.3 Response path (upstream → agent)

The upstream responds either with a single JSON object (`application/json`) or
an SSE stream (`text/event-stream`) carrying one or more JSON-RPC messages.

- **JSON:** parse, run the chain (`ServerToAgent`), forward or replace with an
  error; return to the agent with upstream status/headers.
- **SSE:** stream events as they arrive; for each event whose `data:` is a
  JSON-RPC message, run the chain. `Allow`/`Mutate` ⇒ emit the (mutated) event
  to the agent; `Deny` ⇒ emit an error event in its place. Non-message events
  (comments, pings) pass through. The stream stays streaming (no full
  buffering) so latency and memory are bounded.

### 3.4 Standalone SSE (GET) — server-initiated

MCP Streamable HTTP allows the client to `GET` the endpoint to open a
server→client SSE stream (server-initiated requests/notifications). BlivAST
proxies this GET: it opens the upstream stream and applies the
`ServerToAgent` chain to each event exactly as in 3.3. (MVP: proxy + intercept;
no reconnection/replay of `Last-Event-ID` beyond passing the header through.)

### 3.5 Fail-closed rules

Body over the size cap, un-parseable JSON-RPC, a scan/interceptor failure, or
an upstream transport error ⇒ the agent receives a JSON-RPC error and the event
is audited; no un-inspected content is forwarded in either direction.

---

## 4. New crate `blivast-http`

| Unit | Responsibility |
|------|----------------|
| `gateway` | axum app: the MCP endpoint route (`POST` + `GET`), wiring the chain, audit, and upstream client into a per-server `Gateway`. |
| `upstream` | reqwest client: forward a request body to `url`, return the (streaming) response; header allow-list. |
| `sse` | parse/emit SSE frames; map each `data:` payload to a `Message` and back, so the chain runs per event. |
| `serve` | bind `listen`, run the axum server until shutdown. |

Reused unchanged: `blivast-core` (`Message`, `MsgContext`, `Direction`),
`blivast-policy` (`InterceptorChain`, built-ins, `DetectAdapter`),
`blivast-detect`, `blivast-audit`, `blivast-config`.

### 4.1 Interfaces

```rust
// blivast-http
pub struct Gateway {
    chain: Arc<InterceptorChain>,
    audit: Arc<Mutex<Box<dyn AuditSink + Send>>>,
    upstream: Upstream,         // reqwest client + base url + header allow-list
    server: String,
    mode: Mode,
    max_body: usize,
}

impl Gateway {
    pub fn new(cfg: &ServerCfg, chain: InterceptorChain, audit: impl AuditSink + Send + 'static) -> anyhow::Result<Gateway>;
    pub async fn serve(self, listen: SocketAddr) -> anyhow::Result<()>;
}
```

The per-message decision logic (parse → `MsgContext` → `chain.run` → audit →
forward/deny-synth) is shared with the stdio proxy's rules; where practical it
is factored so both transports apply identical semantics.

---

## 5. Configuration

`ServerCfg` gains a transport selector; existing stdio configs are unchanged
(`transport` defaults to `stdio`).

```yaml
version: 1
servers:
  - name: remote-docs
    transport: http
    url: "https://mcp.example.com/mcp"   # upstream MCP endpoint
    listen: "127.0.0.1:8900"             # where the agent connects
    policy:
      mode: enforce
      allow_tools: ["search", "fetch"]
      injection:
        enabled: true
        threshold: 10
    # `cmd` is omitted for http
audit:
  path: ./blivast-audit.log
  hash_chain: true
```

Validation (fail-closed at load): `transport: http` requires `url` and
`listen` and forbids `cmd`; `transport: stdio` (default) requires `cmd` and
forbids `url`/`listen`.

---

## 6. Headers & sessions

- **Pass through** (allow-list): `Mcp-Session-Id`, `MCP-Protocol-Version`,
  `Authorization`, `Content-Type`, `Accept`, `Last-Event-ID`. The upstream owns
  session lifecycle; BlivAST is stateless w.r.t. sessions in F3 (it relays the
  session id both ways).
- **Not** forwarded: hop-by-hop headers (`Connection`, `Transfer-Encoding`, …)
  and anything not on the allow-list, to avoid smuggling.

---

## 7. Error handling & limits

- Request/response body cap (`max_body`, default e.g. 8 MiB for non-stream
  bodies); over cap ⇒ fail-closed Deny. SSE is streamed, not capped as a whole,
  but each event's `data:` is subject to the detector's existing per-scan cap.
- Upstream connection/timeout error ⇒ JSON-RPC error to the agent + audit; the
  listener stays up for other requests.
- Interceptor panic ⇒ Deny (F1 chain property, unchanged).
- `#![forbid(unsafe_code)]`, `thiserror` internally, `anyhow` at the edge.

---

## 8. Testing strategy

| Level | What |
|-------|------|
| Unit | SSE frame parse/emit round-trip; header allow-list filtering; transport config validation. |
| Integration | A mock upstream MCP server (axum in the test) returning JSON and SSE; drive BlivAST's gateway over HTTP and assert: allowed tool forwarded + echoed; denied tool blocked (JSON-RPC error, upstream never hit); **injected tool output in an SSE event blocked**; audit recorded + verifies. |
| Fail-closed | Oversized body ⇒ Deny; malformed JSON-RPC ⇒ Deny; upstream down ⇒ error + listener survives. |
| Parity | The same policy YAML (minus transport) yields the same allow/deny decisions over HTTP as over stdio for a shared set of messages. |

---

## 9. Roadmap position

| Phase | Deliverable |
|-------|-------------|
| **F3 (this spec)** | Streamable HTTP reverse proxy (POST JSON+SSE, GET SSE), transport config, header/session pass-through, parity with stdio policy, fail-closed, tests incl. a real-ish mock upstream. |
| F2.5 | Local ML detector layer; sanitize/warn actions (applies to both transports). |
| F4 | Enterprise daemon (central multi-agent governance over both transports), SSO, SIEM audit sink, maintained signature feed, TLS/mTLS, agent authn. |

## 10. Open items (non-blocking)
- `Last-Event-ID` replay/resumption semantics (pass-through only in F3).
- Batch JSON-RPC: inspect each element; deny-one behavior (deny whole batch vs
  per-element) — default deny the offending element's response, decided at impl.
- Backpressure tuning for very long SSE streams.
