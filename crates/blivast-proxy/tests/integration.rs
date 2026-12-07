use std::time::Duration;

use blivast_audit::{AuditEntryInput, AuditError, AuditSink, FileAuditSink};
use blivast_config::{Mode, PolicyCfg, ServerCfg};
use blivast_policy::{InterceptorChain, ScopeTools};
use blivast_proxy::Proxy;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const ECHO: &str = env!("CARGO_BIN_EXE_echo_server");
const CRASH: &str = env!("CARGO_BIN_EXE_crashing_server");

/// Audit sink that always fails, to prove forward paths fail closed.
struct FailingSink;
impl AuditSink for FailingSink {
    fn record(&mut self, _input: AuditEntryInput) -> Result<(), AuditError> {
        Err(AuditError::Io("simulated audit failure".into()))
    }
}

fn cfg(mode: Mode, allow: Option<Vec<String>>) -> ServerCfg {
    cfg_cmd(ECHO, mode, allow)
}

fn cfg_cmd(bin: &str, mode: Mode, allow: Option<Vec<String>>) -> ServerCfg {
    ServerCfg {
        name: "mock".into(),
        transport: blivast_config::Transport::Stdio,
        cmd: vec![bin.into()],
        url: None,
        listen: None,
        auth: None,
        tls: None,
        policy: PolicyCfg {
            mode,
            allow_tools: allow,
            deny_paths: vec![],
            injection: None,
        },
    }
}

fn call(id: u32, tool: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}"}}}}"#)
}

async fn next_line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> String {
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(5), r.read_line(&mut line))
        .await
        .expect("timed out waiting for a response")
        .expect("read error");
    line.trim().to_string()
}

#[tokio::test]
async fn allows_listed_tool_and_blocks_unlisted() {
    let dir = tempfile::tempdir().unwrap();
    let audit = FileAuditSink::open(&dir.path().join("a.log")).unwrap();
    let chain = InterceptorChain::new(vec![Box::new(ScopeTools::new(Some(vec![
        "read_file".into()
    ])))]);
    let proxy = Proxy::spawn(
        &cfg(Mode::Enforce, Some(vec!["read_file".into()])),
        chain,
        audit,
    )
    .unwrap();

    let (proxy_side, agent_side) = tokio::io::duplex(8192);
    let (pr, pw) = tokio::io::split(proxy_side);
    let handle = tokio::spawn(proxy.run(pr, pw));

    let (ar, mut aw) = tokio::io::split(agent_side);
    let mut reader = BufReader::new(ar);

    // Allowed tool: forwarded, echoed back.
    aw.write_all(format!("{}\n", call(1, "read_file")).as_bytes())
        .await
        .unwrap();
    let r1 = next_line(&mut reader).await;
    assert!(
        r1.contains("echo"),
        "allowed call should be echoed, got: {r1}"
    );
    assert!(!r1.contains("error"), "allowed call must not error: {r1}");

    // Denied tool: blocked, error returned, server never sees it.
    aw.write_all(format!("{}\n", call(2, "delete_file")).as_bytes())
        .await
        .unwrap();
    let r2 = next_line(&mut reader).await;
    assert!(
        r2.contains("error"),
        "denied call should return an error: {r2}"
    );
    assert!(
        r2.contains("not in allow_tools"),
        "deny reason should surface: {r2}"
    );

    drop(aw);
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
}

#[tokio::test]
async fn malformed_frame_is_denied_not_crash() {
    let dir = tempfile::tempdir().unwrap();
    let audit = FileAuditSink::open(&dir.path().join("a.log")).unwrap();
    // Empty chain: allow everything that parses.
    let chain = InterceptorChain::new(vec![]);
    let proxy = Proxy::spawn(&cfg(Mode::Enforce, None), chain, audit).unwrap();

    let (proxy_side, agent_side) = tokio::io::duplex(8192);
    let (pr, pw) = tokio::io::split(proxy_side);
    let handle = tokio::spawn(proxy.run(pr, pw));

    let (ar, mut aw) = tokio::io::split(agent_side);
    let mut reader = BufReader::new(ar);

    // Garbage -> error back, proxy stays alive.
    aw.write_all(b"not json at all\n").await.unwrap();
    let r1 = next_line(&mut reader).await;
    assert!(r1.contains("error"), "malformed frame should error: {r1}");

    // Following valid frame still works.
    aw.write_all(format!("{}\n", call(7, "anything")).as_bytes())
        .await
        .unwrap();
    let r2 = next_line(&mut reader).await;
    assert!(
        r2.contains("echo"),
        "proxy should still serve after malformed: {r2}"
    );

    drop(aw);
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
}

#[tokio::test]
async fn audit_write_failure_fails_closed() {
    // Empty chain (would allow), but the audit sink always fails. Under
    // enforce, an unrecordable message must NOT reach the server.
    let chain = InterceptorChain::new(vec![]);
    let proxy = Proxy::spawn(&cfg(Mode::Enforce, None), chain, FailingSink).unwrap();

    let (proxy_side, agent_side) = tokio::io::duplex(8192);
    let (pr, pw) = tokio::io::split(proxy_side);
    let handle = tokio::spawn(proxy.run(pr, pw));

    let (ar, mut aw) = tokio::io::split(agent_side);
    let mut reader = BufReader::new(ar);

    aw.write_all(format!("{}\n", call(1, "read_file")).as_bytes())
        .await
        .unwrap();
    let r1 = next_line(&mut reader).await;
    assert!(
        r1.contains("error") && !r1.contains("echo"),
        "audit failure must fail closed (error, not forwarded): {r1}"
    );

    drop(aw);
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
}

#[tokio::test]
async fn child_crash_errors_inflight_request_without_hanging() {
    // crashing_server reads one request then exits without replying.
    let dir = tempfile::tempdir().unwrap();
    let audit = FileAuditSink::open(&dir.path().join("a.log")).unwrap();
    let chain = InterceptorChain::new(vec![]); // allow, so it forwards
    let proxy = Proxy::spawn(&cfg_cmd(CRASH, Mode::Enforce, None), chain, audit).unwrap();

    let (proxy_side, agent_side) = tokio::io::duplex(8192);
    let (pr, pw) = tokio::io::split(proxy_side);
    let handle = tokio::spawn(proxy.run(pr, pw));

    let (ar, mut aw) = tokio::io::split(agent_side);
    let mut reader = BufReader::new(ar);

    aw.write_all(format!("{}\n", call(42, "read_file")).as_bytes())
        .await
        .unwrap();

    // The in-flight request must receive a synthesized error, not hang.
    let r1 = next_line(&mut reader).await;
    assert!(
        r1.contains("error") && r1.contains("terminated"),
        "in-flight request should get a server-terminated error: {r1}"
    );

    // run() must return (not hang) within the timeout.
    let done = tokio::time::timeout(Duration::from_secs(5), handle).await;
    assert!(done.is_ok(), "proxy must not hang after child crash");
}
