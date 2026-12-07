use std::sync::Mutex;

use blivast_audit::{AuditEntryInput, AuditError, AuditSink};
use blivast_config::Mode;
use blivast_core::Direction;
use blivast_http::{decide, Routed, SharedAudit};
use blivast_policy::{InterceptorChain, ScopeTools};

struct MemSink;
impl AuditSink for MemSink {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        Ok(())
    }
}
fn sink() -> SharedAudit {
    Mutex::new(Box::new(MemSink))
}

fn chain() -> InterceptorChain {
    InterceptorChain::new(vec![Box::new(ScopeTools::new(Some(vec!["ok".into()])))])
}

fn call(id: u32, tool: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}"}}}}"#)
}

#[tokio::test]
async fn allows_listed_tool() {
    let s = sink();
    let r = decide(
        &chain(),
        &s,
        "srv",
        Direction::AgentToServer,
        Mode::Enforce,
        &call(1, "ok"),
    )
    .await;
    assert!(matches!(r, Routed::Forward(_)));
}

#[tokio::test]
async fn denies_unlisted_tool() {
    let s = sink();
    let r = decide(
        &chain(),
        &s,
        "srv",
        Direction::AgentToServer,
        Mode::Enforce,
        &call(2, "bad"),
    )
    .await;
    match r {
        Routed::ReplyToAgent(l) => assert!(l.contains("-32001")),
        other => panic!("expected reply, got {other:?}"),
    }
}

#[tokio::test]
async fn malformed_is_denied() {
    let s = sink();
    let r = decide(
        &chain(),
        &s,
        "srv",
        Direction::AgentToServer,
        Mode::Enforce,
        "not json",
    )
    .await;
    match r {
        Routed::ReplyToAgent(l) => assert!(l.contains("-32700")),
        other => panic!("expected reply, got {other:?}"),
    }
}

#[tokio::test]
async fn monitor_forwards_denied() {
    let s = sink();
    let r = decide(
        &chain(),
        &s,
        "srv",
        Direction::AgentToServer,
        Mode::Monitor,
        &call(3, "bad"),
    )
    .await;
    assert!(
        matches!(r, Routed::Forward(_)),
        "monitor forwards would-deny"
    );
}
