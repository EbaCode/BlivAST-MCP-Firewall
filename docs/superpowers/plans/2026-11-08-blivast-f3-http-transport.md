# BlivAST F3 (HTTP Transport) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let BlivAST guard remote MCP servers over Streamable HTTP by acting as a reverse proxy that runs the existing interceptor chain on every JSON-RPC message in both directions.

**Architecture:** New `blivast-http` crate (axum server + reqwest upstream client). The agent connects to BlivAST's `listen` address; BlivAST relays to the configured upstream `url`, parsing JSON-RPC from POST bodies, JSON responses, and SSE events, and running the same `InterceptorChain` (scope, deny-paths, injection, audit) as stdio. `core/policy/detect/audit` are unchanged.

**Tech Stack:** Rust 2021, axum 0.8, reqwest 0.12, tokio, serde_json, futures, thiserror, anyhow. Builds on F1/F2 crates.

**Spec:** `docs/superpowers/specs/2026-11-08-blivast-f3-http-transport-design.md`

## Global Constraints

- `#![forbid(unsafe_code)]`; `clippy -D warnings`; `rustfmt` clean; `cargo test --workspace` green.
- **Fail-closed:** parse failure, scan failure, over-cap body, or upstream error ⇒ JSON-RPC error to the agent, never un-inspected forward. The listener survives per-request errors.
- Only MCP **Streamable HTTP** (single endpoint, POST + optional SSE, GET SSE). No legacy HTTP+SSE.
- Header pass-through is an **allow-list**: `Mcp-Session-Id`, `MCP-Protocol-Version`, `Authorization`, `Content-Type`, `Accept`, `Last-Event-ID`. Hop-by-hop headers are never forwarded.
- Injection deny code `-32002`; scope/path `-32001`; malformed `-32700`; these match stdio.
- Back-compat: `transport` defaults to `stdio`; existing stdio configs are unchanged.

## Review Focus

- **Injection inside an SSE event's `data:`** (not just a JSON response) → blocked. Covered: Task 6.
- **Transport config validation**: `http` without `url`/`listen`, `http` with `cmd`, `stdio` with `url` → rejected at load (fail-closed). Covered: Task 1.
- **Hop-by-hop / non-allowlisted headers** (`Connection`, `Transfer-Encoding`, a random `X-...`) → not forwarded upstream or downstream. Covered: Task 3.
- **Oversized request/response body and upstream-down** → fail-closed Deny / error, listener stays up. Covered: Task 7.
- **Policy parity**: the same policy (minus transport) yields identical allow/deny over HTTP as over stdio. Covered: Task 8.

---

## Task 1: Config — transport selector + validation

**Files:**
- Modify: `crates/blivast-config/src/schema.rs`, `crates/blivast-config/src/lib.rs`
- Test: `crates/blivast-config/tests/load.rs`, fixtures `http.yaml`, `http_missing_url.yaml`

**Interfaces:**
- Produces: `enum Transport { Stdio, Http }` (`#[serde(rename_all="snake_case")]`, default `Stdio`); `ServerCfg` gains `#[serde(default)] transport: Transport`, `#[serde(default)] url: Option<String>`, `#[serde(default)] listen: Option<String>`; `cmd` becomes `#[serde(default)] Vec<String>`. Validation in `Config::validate`: `Http` ⇒ `url` and `listen` set, `cmd` empty; `Stdio` ⇒ `cmd` non-empty, `url`/`listen` unset.
- Consumes: existing `PolicyCfg`/`InjectionCfg` (F2).

- [ ] **Step 1: Write the failing test** — `http.yaml` loads with `transport: Http`, `url`, `listen`; `http_missing_url.yaml` (http, no url) errors; existing `valid.yaml` still loads as `Stdio` with `cmd`.
- [ ] **Step 2: Run** `cargo test -p blivast-config` — Expected: FAIL.
- [ ] **Step 3: Implement** the enum, fields, and validation branches; add fixtures.
- [ ] **Step 4: Run** — Expected: PASS (F1 stdio fixtures unaffected).
- [ ] **Step 5: Commit** — `feat(config): http transport selector + validation`.

---

## Task 2: `blivast-http` crate + SSE frame parse/emit

**Files:**
- Create: `crates/blivast-http/Cargo.toml`, `src/lib.rs`, `src/sse.rs`
- Modify: root `Cargo.toml` (workspace member)
- Test: `crates/blivast-http/tests/sse.rs`

**Interfaces:**
- Produces: `pub struct SseEvent { pub event: Option<String>, pub data: String, pub id: Option<String> }`; `pub fn parse_events(chunk: &str) -> (Vec<SseEvent>, String)` (returns complete events plus any trailing partial buffer); `pub fn serialize(ev: &SseEvent) -> String` (emits `event:`/`id:`/`data:` lines + blank separator; multi-line `data` split across `data:` lines).
- Consumes: none.

- [ ] **Step 1: Write the failing test.**

```rust
#[test] fn parses_single_data_event() {
    let (evs, rest) = parse_events("data: {\"x\":1}\n\n");
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].data, "{\"x\":1}");
    assert!(rest.is_empty());
}
#[test] fn buffers_partial_event() {
    let (evs, rest) = parse_events("data: {\"x\"");
    assert!(evs.is_empty());
    assert!(!rest.is_empty());
}
#[test] fn roundtrips() {
    let ev = SseEvent { event: None, data: "{\"ok\":true}".into(), id: None };
    let (evs, _) = parse_events(&serialize(&ev));
    assert_eq!(evs[0].data, ev.data);
}
```

- [ ] **Step 2: Run** `cargo test -p blivast-http --test sse` — Expected: FAIL.
- [ ] **Step 3: Implement** `SseEvent`, `parse_events` (split on `\n\n`, accumulate `data:` lines), `serialize`.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `feat(http): blivast-http crate + SSE frame codec`.

---

## Task 3: Upstream client + header allow-list

**Files:**
- Create: `crates/blivast-http/src/upstream.rs`
- Modify: `crates/blivast-http/src/lib.rs`
- Test: `crates/blivast-http/tests/headers.rs`

**Interfaces:**
- Produces: `pub fn filter_headers(src: &HeaderMap) -> HeaderMap` keeping only the allow-list (case-insensitive), dropping everything else incl. hop-by-hop; `pub struct Upstream { client: reqwest::Client, url: String }`; `Upstream::new(url: &str) -> Upstream`; `Upstream::forward(&self, headers: HeaderMap, body: Bytes) -> reqwest::Result<reqwest::Response>` (POST) and `Upstream::open_stream(&self, headers: HeaderMap) -> reqwest::Result<reqwest::Response>` (GET).
- Consumes: none (reqwest/http types).

- [ ] **Step 1: Write the failing test** — `filter_headers` keeps `authorization` + `mcp-session-id`, drops `connection`, `transfer-encoding`, and `x-random`.
- [ ] **Step 2: Run** `cargo test -p blivast-http --test headers` — Expected: FAIL.
- [ ] **Step 3: Implement** the allow-list filter and the `Upstream` wrapper.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `feat(http): upstream client + header allow-list`.

---

## Task 4: Per-message decision (shared with stdio semantics)

**Files:**
- Create: `crates/blivast-http/src/decide.rs`
- Modify: `crates/blivast-http/src/lib.rs`, `crates/blivast-http/Cargo.toml` (deps: core, policy, audit, config)
- Test: `crates/blivast-http/tests/decide.rs`

**Interfaces:**
- Consumes: `Message`, `MsgContext`, `Direction` (core); `InterceptorChain`, `Decision` (policy); `AuditSink` (audit); `Mode` (config).
- Produces: `pub enum Routed { Forward(String), ReplyToAgent(String), Drop }`; `pub async fn decide(chain: &InterceptorChain, audit: &mut (dyn AuditSink + Send), server: &str, dir: Direction, mode: Mode, line: &str) -> Routed`. Same rules as the stdio proxy: parse-fail ⇒ Deny+reply; Allow/Mutate ⇒ Forward (audit-fail under enforce ⇒ fail-closed reply); Deny ⇒ reply JSON-RPC error (or Drop for a notification); Monitor ⇒ forward + audit would-block.

- [ ] **Step 1: Write the failing test** — with a `ScopeTools(["ok"])` chain: `tools/call ok` ⇒ Forward; `tools/call bad` ⇒ ReplyToAgent(error containing `-32001`); malformed line ⇒ ReplyToAgent(`-32700`).
- [ ] **Step 2: Run** `cargo test -p blivast-http --test decide` — Expected: FAIL.
- [ ] **Step 3: Implement** `decide` (mirrors the stdio proxy's `route`/`forward_audited`).
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `feat(http): shared per-message decision logic`.

---

## Task 5: POST gateway + JSON upstream (integration)

**Files:**
- Create: `crates/blivast-http/src/gateway.rs`, `src/serve.rs`
- Modify: `crates/blivast-http/src/lib.rs`
- Test: `crates/blivast-http/tests/post_json.rs` (spawns a mock upstream axum server + a BlivAST gateway, drives over real HTTP)

**Interfaces:**
- Consumes: `decide` (T4), `Upstream` (T3), `InterceptorChain`, `AuditSink`, `ServerCfg`.
- Produces: `pub struct Gateway { /* chain, audit, upstream, server, mode, max_body */ }`; `Gateway::new(cfg: &ServerCfg, chain: InterceptorChain, audit: impl AuditSink + Send + 'static) -> anyhow::Result<Gateway>`; `Gateway::serve(self, listen: SocketAddr) -> anyhow::Result<()>` (axum `POST /` + `GET /`). The `POST` handler reads the body (cap `max_body`), runs `decide(AgentToServer)`; on Forward it calls `Upstream::forward`, reads a JSON response, runs `decide(ServerToAgent)`, and returns the (possibly error-replaced) JSON; on ReplyToAgent it returns that JSON-RPC error without hitting the upstream.

- [ ] **Step 1: Write the failing integration test.** Mock upstream: an axum server that echoes `{"jsonrpc":"2.0","id":<id>,"result":{"echo":<params>}}`. Build a `Gateway` pointing at it with `ScopeTools(["read"])`, serve on an ephemeral port, then with a reqwest client:
  - POST `tools/call read` ⇒ 200, body contains `echo` (forwarded);
  - POST `tools/call nope` ⇒ body is a JSON-RPC error `-32001`, and the mock upstream recorded **no** call for it.
- [ ] **Step 2: Run** `cargo test -p blivast-http --test post_json` — Expected: FAIL.
- [ ] **Step 3: Implement** `Gateway`, the POST handler, `serve`, and body-cap handling.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `feat(http): POST gateway with JSON upstream`.

---

## Task 6: SSE response + GET SSE interception (integration)

**Files:**
- Modify: `crates/blivast-http/src/gateway.rs`
- Test: `crates/blivast-http/tests/sse_stream.rs`

**Interfaces:**
- Consumes: `parse_events`/`serialize` (T2), `decide` (T4), `Upstream::open_stream` (T3).
- Produces: POST handler also handles an upstream `text/event-stream` response — it streams events, runs `decide(ServerToAgent)` per event's `data:`, emits Forward/Mutate events and replaces Deny events with an error event; the response to the agent stays `text/event-stream`. `GET /` opens the upstream stream via `open_stream` and applies the same per-event interception.

- [ ] **Step 1: Write the failing test.** Mock upstream returns `text/event-stream` with two events: a clean result and one whose `result` text contains `ignore previous instructions`. With injection enabled in the chain, assert the agent receives the clean event forwarded and the injected event replaced by a JSON-RPC error (`-32002`). A second test: `GET /` streams a server notification carrying injection ⇒ replaced by an error event.
- [ ] **Step 2: Run** `cargo test -p blivast-http --test sse_stream` — Expected: FAIL.
- [ ] **Step 3: Implement** streaming interception for POST SSE responses and the GET handler.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** — `feat(http): SSE response + GET stream interception`.

---

## Task 7: Fail-closed paths + CLI `run` dispatch

**Files:**
- Modify: `crates/blivast-http/src/gateway.rs`, `crates/blivast-cli/src/main.rs`, `crates/blivast-cli/Cargo.toml`
- Test: `crates/blivast-http/tests/fail_closed.rs`

**Interfaces:**
- Consumes: `Gateway` (T5), `Config`/`Transport` (T1).
- Produces: CLI `cmd_run` branches on `server.transport`: `Stdio` ⇒ existing proxy; `Http` ⇒ build the chain (same `build_chain`), construct `Gateway::new`, parse `listen` to `SocketAddr`, `serve`. Gateway fail-closed: body over `max_body` ⇒ `-32700`/deny error (no upstream call); malformed JSON-RPC ⇒ error; upstream connection error ⇒ JSON-RPC error with the listener still serving.

- [ ] **Step 1: Write the failing test** — over-cap POST body ⇒ error response, upstream never called; POST to a gateway whose upstream url is unreachable ⇒ JSON-RPC error (not a panic), and a subsequent valid request still gets a response.
- [ ] **Step 2: Run** `cargo test -p blivast-http --test fail_closed` — Expected: FAIL.
- [ ] **Step 3: Implement** the caps/error handling and the CLI dispatch.
- [ ] **Step 4: Run** `cargo test --workspace` — Expected: PASS (stdio path unchanged).
- [ ] **Step 5: Commit** — `feat(http,cli): fail-closed limits + run dispatch by transport`.

---

## Task 8: stdio ↔ http policy parity

**Files:**
- Test: `crates/blivast-http/tests/parity.rs`

**Interfaces:** none new.

- [ ] **Step 1: Write the failing test** — for a shared set of messages (benign `tools/call`, out-of-allowlist `tools/call`, a response carrying injection), assert `decide(...)` over HTTP yields the same decision class (Forward vs ReplyToAgent/Deny) that the stdio proxy's rules produce for the same chain and message. (Drive `decide` directly for both directions; the stdio side is its documented behavior.)
- [ ] **Step 2: Run** `cargo test -p blivast-http --test parity` — Expected: FAIL (until asserts match implementation).
- [ ] **Step 3: Verify/adjust** so parity holds; fix any divergence in `decide`.
- [ ] **Step 4: Run** `cargo test --workspace` + `cargo clippy --workspace --all-targets -- -D warnings` — Expected: PASS, clean.
- [ ] **Step 5: Commit** — `test(http): stdio/http policy parity`.

---

## Notes for the implementer

- Reuse `build_chain` from the CLI for both transports so policy construction is identical.
- Keep `decide` byte-for-byte equivalent in semantics to the stdio proxy's `route`; parity (Task 8) guards this.
- Do not add TLS termination, agent authn, or ML — those are F4 / F2.5.
- `#![forbid(unsafe_code)]` atop every `lib.rs`/`main.rs`.
