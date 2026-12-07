# BlivAST F1 (MVP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a zero-trust stdio proxy that sits between an AI agent and one MCP server, enforcing allowlist/scope/deny-path policy with a tamper-evident audit log.

**Architecture:** Cargo workspace. A pass-through proxy spawns the real MCP server as a child and owns its stdio. Every JSON-RPC frame runs through an ordered `Interceptor` chain; the first `Deny` short-circuits and a JSON-RPC error goes back to the agent. Fail-closed everywhere: parse errors, panics, and invalid config block rather than forward.

**Tech Stack:** Rust (edition 2021), tokio (async), serde / serde_json / serde_yaml, thiserror, anyhow, sha2, async-trait, clap. Dev: cargo-fuzz, cargo-deny, cargo-audit.

**Spec:** `docs/superpowers/specs/2026-11-08-blivast-mcp-firewall-design.md`

## Global Constraints

- Language: Rust, edition 2021. `#![forbid(unsafe_code)]` in every crate.
- Runtime: tokio. Async traits via `async-trait`.
- Security posture: **fail-closed, default-deny.** No code path forwards an un-inspected message. Missing `allow_tools` under `mode: enforce` = deny all tool calls.
- Lints: `clippy -D warnings`, `rustfmt` clean.
- JSON-RPC: version 2.0. Framing = newline-delimited JSON (one JSON value per line) over stdio.
- Config format: YAML, top-level `version: 1`. Unknown/absent version → refuse to start.
- Audit: append-only JSONL, each record hash-chains the previous (`prev_hash` = SHA-256 of prior record's canonical bytes).
- Crate names / binary: crates `blivast-core|policy|detect|config|audit|proxy|cli`; binary `blivast`.

## Review Focus

- **Malformed JSON-RPC frame from either side** → fail-closed Deny + audit, proxy stays alive (not a crash). Covered: Task 2 tests, Task 8 integration.
- **`tools/call` with no `allow_tools` configured under enforce** → denied (secure default), not allowed. Covered: Task 4.
- **Deny-path match against `params.path` with glob + path traversal (`../`, absolute `/etc/passwd`)** → denied. Covered: Task 4.
- **Interceptor panic mid-chain** → caught, converted to Deny, gate stays closed. Covered: Task 3.
- **Child MCP server exits/crashes mid-session** → in-flight requests get JSON-RPC errors, proxy exits non-zero, audit records it. Covered: Task 8.

---

## Task 1: Workspace scaffold + `blivast-core` JSON-RPC model

**Files:**
- Create: `Cargo.toml` (workspace), `rust-toolchain.toml`, `deny.toml`
- Create: `crates/blivast-core/Cargo.toml`, `crates/blivast-core/src/lib.rs`
- Create: `crates/blivast-core/src/message.rs`, `crates/blivast-core/src/error.rs`
- Test: `crates/blivast-core/tests/message_roundtrip.rs`

**Interfaces:**
- Produces: `Message` enum `{ Request{id:Value,method:String,params:Option<Value>}, Response{id:Value,result:Option<Value>,error:Option<RpcError>}, Notification{method:String,params:Option<Value>} }`; `RpcError{code:i64,message:String,data:Option<Value>}`; `Message::parse(&str)->Result<Message, CoreError>`; `Message::to_line(&self)->String`; `CoreError` (thiserror).

- [ ] **Step 1: Write the failing test** — round-trip each variant + a parse-failure case.

```rust
#[test] fn parses_request() {
    let m = Message::parse(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}"#).unwrap();
    assert!(matches!(m, Message::Request{ method, .. } if method == "tools/call"));
}
#[test] fn rejects_non_json() { assert!(Message::parse("not json").is_err()); }
#[test] fn request_roundtrips() {
    let line = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":null}"#;
    let m = Message::parse(line).unwrap();
    assert_eq!(Message::parse(&m.to_line()).unwrap(), m);  // Message derives PartialEq
}
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-core`. Expected: FAIL (no `Message`).
- [ ] **Step 3: Implement** `Message`, `RpcError`, `CoreError`, `parse`, `to_line` in `message.rs`/`error.rs`. Use `serde`/`serde_json`; distinguish variants by presence of `method` vs `result`/`error` vs absence of `id`. Add `#![forbid(unsafe_code)]`.
- [ ] **Step 4: Run to verify pass** — `cargo test -p blivast-core`. Expected: PASS.
- [ ] **Step 5: Commit** — `feat(core): JSON-RPC 2.0 message model + parse/serialize`.

---

## Task 2: `MsgContext` extraction

**Files:**
- Create: `crates/blivast-core/src/context.rs`
- Modify: `crates/blivast-core/src/lib.rs` (export)
- Test: `crates/blivast-core/tests/context.rs`

**Interfaces:**
- Consumes: `Message` (Task 1).
- Produces: `enum Direction { AgentToServer, ServerToAgent }`; `struct MsgContext { server:String, direction:Direction, method:Option<String>, tool:Option<String>, request_id:Option<Value> }`; `MsgContext::from(server:&str, dir:Direction, msg:&Message)->MsgContext`. `tool` is `Some` only when `method=="tools/call"`, read from `params.name`.

- [ ] **Step 1: Write the failing test.**

```rust
#[test] fn extracts_tool_from_tools_call() {
    let m = Message::parse(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/x"}}}"#).unwrap();
    let ctx = MsgContext::from("fs", Direction::AgentToServer, &m);
    assert_eq!(ctx.tool.as_deref(), Some("read_file"));
}
#[test] fn no_tool_for_plain_method() {
    let m = Message::parse(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
    assert_eq!(MsgContext::from("fs", Direction::AgentToServer, &m).tool, None);
}
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-core context`.
- [ ] **Step 3: Implement** `Direction`, `MsgContext`, `from`.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(core): MsgContext extraction (method/tool/direction)`.

---

## Task 3: `blivast-policy` — Interceptor trait + chain

**Files:**
- Create: `crates/blivast-policy/Cargo.toml`, `src/lib.rs`, `src/decision.rs`, `src/chain.rs`
- Test: `crates/blivast-policy/tests/chain.rs`

**Interfaces:**
- Consumes: `MsgContext`, `Message` (core).
- Produces: `enum Decision { Allow, Deny{code:i64,reason:String}, Mutate(Message) }`; `#[async_trait] trait Interceptor { fn name(&self)->&str; async fn inspect(&self,ctx:&MsgContext,msg:&Message)->Decision }`; `struct InterceptorChain(Vec<Box<dyn Interceptor>>)` with `fn new(Vec<Box<dyn Interceptor>>)->Self` and `async fn run(&self,ctx,msg)->Decision`. `run`: iterate in order; first non-`Allow` short-circuits; `Mutate` replaces the message threaded to later interceptors; a panic in `inspect` is caught and becomes `Deny{code:-32000,reason:"interceptor panicked"}`.

- [ ] **Step 1: Write the failing test** — order/short-circuit, mutate threading, panic→Deny.

```rust
// AllowAll, DenyAll{reason}, Panic test doubles implement Interceptor.
#[tokio::test] async fn first_deny_short_circuits() {
    let chain = InterceptorChain::new(vec![Box::new(DenyAll("no")), Box::new(RecordCalled)]);
    assert!(matches!(chain.run(&ctx(), &msg()).await, Decision::Deny{..}));
    // RecordCalled must not have run — assert via shared flag.
}
#[tokio::test] async fn panic_becomes_deny() {
    let chain = InterceptorChain::new(vec![Box::new(Panic)]);
    assert!(matches!(chain.run(&ctx(), &msg()).await, Decision::Deny{code:-32000,..}));
}
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-policy`.
- [ ] **Step 3: Implement** `Decision`, `Interceptor`, `InterceptorChain::run`. Catch panics with `futures::FutureExt::catch_unwind` around each `inspect` (requires `AssertUnwindSafe`).
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(policy): Interceptor trait + fail-closed chain`.

---

## Task 4: Built-in interceptors — `ScopeTools`, `DenyPaths`

**Files:**
- Create: `crates/blivast-policy/src/builtins.rs`
- Modify: `crates/blivast-policy/src/lib.rs` (export)
- Test: `crates/blivast-policy/tests/builtins.rs`

**Interfaces:**
- Consumes: `Interceptor`, `Decision`, `MsgContext`, `Message`.
- Produces: `struct ScopeTools{ allow: Option<Vec<String>> }` — denies any `tools/call` whose `ctx.tool` is not in `allow`; `allow==None` ⇒ deny all tool calls; non-tool messages ⇒ Allow. `struct DenyPaths{ globs: Vec<String> }` — on `tools/call`, denies if `params.arguments.path` matches any glob (uses `globset`); normalizes `../` before matching so traversal can't escape; non-path tools ⇒ Allow.

- [ ] **Step 1: Write the failing test.**

```rust
#[tokio::test] async fn scope_denies_unlisted_tool() {
    let s = ScopeTools{ allow: Some(vec!["read_file".into()]) };
    assert!(matches!(s.inspect(&ctx_tool("delete_file"), &m).await, Decision::Deny{..}));
}
#[tokio::test] async fn scope_none_denies_all_calls() {
    assert!(matches!(ScopeTools{allow:None}.inspect(&ctx_tool("read_file"), &m).await, Decision::Deny{..}));
}
#[tokio::test] async fn denypaths_blocks_etc_and_traversal() {
    let d = DenyPaths{ globs: vec!["/etc/**".into(), "**/.env".into()] };
    assert!(matches!(d.inspect(&ctx_path("read_file","/etc/passwd"), &m).await, Decision::Deny{..}));
    assert!(matches!(d.inspect(&ctx_path("read_file","/data/../etc/passwd"), &m).await, Decision::Deny{..}));
}
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-policy builtins`.
- [ ] **Step 3: Implement** both interceptors. Normalize path with a pure lexical cleanup (resolve `.`/`..` segments without touching the filesystem) before glob match.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(policy): ScopeTools + DenyPaths interceptors`.

---

## Task 5: `blivast-config` — schema, load, validate

**Files:**
- Create: `crates/blivast-config/Cargo.toml`, `src/lib.rs`, `src/schema.rs`
- Test: `crates/blivast-config/tests/load.rs`, fixtures under `crates/blivast-config/tests/fixtures/`

**Interfaces:**
- Produces: serde structs `Config{ version:u32, servers:Vec<ServerCfg>, audit:AuditCfg }`, `ServerCfg{ name:String, cmd:Vec<String>, policy:PolicyCfg }`, `PolicyCfg{ mode:Mode, allow_tools:Option<Vec<String>>, deny_paths:Vec<String> }`, `enum Mode{Enforce,Monitor}`, `AuditCfg{ path:PathBuf, hash_chain:bool }`; `Config::load(path:&Path)->Result<Config, ConfigError>` — errors on `version != 1`, empty `cmd`, or malformed YAML.

- [ ] **Step 1: Write the failing test** — valid fixture loads; `version: 2` rejected; empty `cmd` rejected.

```rust
#[test] fn loads_valid() { let c = Config::load(Path::new("tests/fixtures/valid.yaml")).unwrap(); assert_eq!(c.servers.len(), 1); }
#[test] fn rejects_bad_version() { assert!(Config::load(Path::new("tests/fixtures/bad_version.yaml")).is_err()); }
#[test] fn rejects_empty_cmd() { assert!(Config::load(Path::new("tests/fixtures/empty_cmd.yaml")).is_err()); }
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-config`.
- [ ] **Step 3: Implement** structs with `#[serde(rename_all="snake_case")]` on `Mode`, `#[serde(default)]` on `deny_paths`, and `load` with explicit post-deserialize validation.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(config): versioned YAML policy schema + validation`.

---

## Task 6: `blivast-audit` — hash-chained sink + verify

**Files:**
- Create: `crates/blivast-audit/Cargo.toml`, `src/lib.rs`
- Test: `crates/blivast-audit/tests/chain.rs`

**Interfaces:**
- Consumes: `MsgContext`, `Decision` (summarized to strings; audit does not depend on `blivast-policy` — pass primitives).
- Produces: `struct AuditEntry{ ts:String, server:String, direction:String, method:Option<String>, tool:Option<String>, decision:String, reason:Option<String>, prev_hash:String, hash:String }`; `trait AuditSink { fn record(&mut self, e: AuditEntryInput) -> Result<(), AuditError> }`; `struct FileAuditSink` implementing it (append JSONL, maintains running `prev_hash`, computes `hash = sha256(canonical_json(entry_without_hash_field))`); `fn verify(path:&Path)->Result<bool, AuditError>` recomputes the chain and returns false if any link breaks. `AuditEntryInput` = the fields minus `prev_hash`/`hash`.

- [ ] **Step 1: Write the failing test** — two records chain; `verify` true; tamper a byte ⇒ `verify` false.

```rust
#[test] fn chain_verifies_then_breaks_on_tamper() {
    let mut s = FileAuditSink::open(&p).unwrap();
    s.record(input("Deny","a")).unwrap(); s.record(input("Allow","b")).unwrap();
    assert!(verify(&p).unwrap());
    // flip a char in the first line
    tamper_first_line(&p);
    assert!(!verify(&p).unwrap());
}
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-audit`.
- [ ] **Step 3: Implement** `FileAuditSink`, canonical serialization (serde_json with sorted keys), SHA-256 via `sha2`, `verify`. First entry `prev_hash = "0"*64`.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(audit): append-only hash-chained audit log + verify`.

---

## Task 7: `blivast-detect` — detector trait + Phase-1 stub

**Files:**
- Create: `crates/blivast-detect/Cargo.toml`, `src/lib.rs`
- Test: `crates/blivast-detect/tests/stub.rs`

**Interfaces:**
- Produces: `#[async_trait] trait InjectionDetector: Send+Sync { async fn scan(&self, text:&str)->DetectVerdict }`; `enum DetectVerdict{ Clean, Suspicious{reason:String} }`; `struct NoopDetector` returning `Clean` always (Phase 1 placeholder, keeps the chain wiring honest). An `Interceptor` adapter wrapping a detector is built in Task 8 where the chain is assembled.

- [ ] **Step 1: Write the failing test** — `NoopDetector::scan` returns `Clean`.
- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-detect`.
- [ ] **Step 3: Implement** trait, verdict, `NoopDetector`.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(detect): InjectionDetector trait + Noop stub (moat seam)`.

---

## Task 8: `blivast-proxy` — stdio transport, child spawn, bidirectional pump

**Files:**
- Create: `crates/blivast-proxy/Cargo.toml`, `src/lib.rs`, `src/transport.rs`, `src/pump.rs`
- Test: `crates/blivast-proxy/tests/integration.rs`, mock server bin `crates/blivast-proxy/tests/bin/echo_server.rs`

**Interfaces:**
- Consumes: `Message`, `MsgContext`, `Direction` (core); `InterceptorChain`, `Decision` (policy); `FileAuditSink` (audit); `Config`/`ServerCfg` (config).
- Produces: `struct Proxy`; `Proxy::spawn(cfg:&ServerCfg, chain:InterceptorChain, audit:FileAuditSink)->Result<Proxy, ProxyError>`; `async fn Proxy::run(self, agent_in:impl AsyncRead, agent_out:impl AsyncWrite)->Result<(), ProxyError>`. Builds the chain from config in the CLI (Task 9), passed in here. On `Deny`, synthesizes a JSON-RPC error `Response` with the deny code/reason back toward the agent and does not forward. Reads/writes are newline-delimited. Two tokio tasks (agent→server, server→agent) over bounded channels; child exit ⇒ error responses for in-flight ids + non-zero result.

- [ ] **Step 1: Write the failing integration test.** Mock `echo_server` reads a line, replies `{"jsonrpc":"2.0","id":<same>,"result":{"echo":<params>}}`. Drive the proxy with an in-memory agent pipe.

```rust
#[tokio::test] async fn allows_listed_tool_and_blocks_unlisted() {
    // chain = ScopeTools{allow:["read_file"]}
    // send tools/call read_file  -> expect echoed result forwarded back
    // send tools/call delete_file -> expect JSON-RPC error response, server never saw it
}
#[tokio::test] async fn malformed_frame_is_denied_not_crash() {
    // send "garbage\n" -> expect JSON-RPC error back, proxy still processes a following valid frame
}
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-proxy`.
- [ ] **Step 3: Implement** `StdioTransport` (newline framing over `tokio::io`), child spawn via `tokio::process::Command` with piped stdio, the two pump tasks, deny→error synthesis, and audit on every decision. Malformed frame ⇒ Deny + audit + continue. Child crash ⇒ error responses + `ProxyError`.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(proxy): stdio transport, child spawn, fail-closed bidirectional pump`.

---

## Task 9: `blivast-cli` — `run`, `validate`, `audit verify`

**Files:**
- Create: `crates/blivast-cli/Cargo.toml`, `src/main.rs`, `src/args.rs`
- Test: `crates/blivast-cli/tests/cli.rs` (uses `assert_cmd`)

**Interfaces:**
- Consumes: everything. Assembles the `InterceptorChain` from `PolicyCfg` (order: `ScopeTools` → `DenyPaths` → detector adapter → audit is applied by the proxy on decision, not as a chain step).
- Produces: binary `blivast` with `clap` subcommands: `run --config <path>` (starts the proxy for the first/only configured server, wiring agent stdio to the process's own stdin/stdout), `validate --config <path>` (loads+validates, prints OK / errors, exit code), `audit verify --path <log>` (prints VALID/BROKEN, exit code).

- [ ] **Step 1: Write the failing test** — `validate` on a good config exits 0; on `version: 2` exits non-zero; `audit verify` on a tampered log exits non-zero.

```rust
#[test] fn validate_ok() { Command::cargo_bin("blivast").unwrap().args(["validate","--config","tests/fixtures/valid.yaml"]).assert().success(); }
#[test] fn validate_bad_version_fails() { /* .assert().failure() */ }
```

- [ ] **Step 2: Run to verify fail** — `cargo test -p blivast-cli`.
- [ ] **Step 3: Implement** `args.rs` (clap derive), `main.rs` dispatch, chain assembly from config, `#[tokio::main]`. Monitor mode: on `Deny` under `Mode::Monitor`, audit the would-block but forward anyway.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Commit** — `feat(cli): blivast run/validate/audit-verify`.

---

## Task 10: End-to-end smoke + hygiene gate

**Files:**
- Create: `examples/filesystem.yaml`, `README.md`
- Create: `fuzz/` target for `Message::parse` (`cargo-fuzz`)
- Create: `.github/workflows/ci.yml`

**Interfaces:** none new.

- [ ] **Step 1: Write a shell/integration smoke** that runs `blivast run` against a real stdio MCP server (or the mock) and asserts a denied tool call is blocked and audited.
- [ ] **Step 2: Add `cargo-fuzz` target** `fuzz_parse` calling `Message::parse` on arbitrary bytes; run a short time-boxed fuzz, confirm no panic.
- [ ] **Step 3: Add CI** (`ci.yml`): `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace`, `cargo deny check`, `cargo audit`, matrix Linux/macOS/Windows.
- [ ] **Step 4: Run** `cargo test --workspace` + `cargo clippy --workspace -- -D warnings`. Expected: PASS, clean.
- [ ] **Step 5: Commit** — `chore: e2e smoke, fuzz target, CI + supply-chain gate`.

---

## Notes for the implementer

- Build crates in task order; later crates depend on earlier interfaces exactly as the Interfaces blocks state.
- Keep `#![forbid(unsafe_code)]` atop every `lib.rs`/`main.rs`.
- Prefer `thiserror` inside crates, `anyhow` only at the CLI boundary.
- Do not add HTTP, ML detection, or the daemon — those are F2–F4.
