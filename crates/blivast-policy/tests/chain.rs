use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use blivast_core::{Direction, Message, MsgContext};
use blivast_policy::{Decision, Interceptor, InterceptorChain, PANIC_DENY_CODE};

fn msg() -> Message {
    Message::parse(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap()
}
fn ctx(m: &Message) -> MsgContext {
    MsgContext::from("fs", Direction::AgentToServer, m)
}

struct AllowAll;
#[async_trait]
impl Interceptor for AllowAll {
    fn name(&self) -> &str {
        "allow"
    }
    async fn inspect(&self, _c: &MsgContext, _m: &Message) -> Decision {
        Decision::Allow
    }
}

struct DenyAll(&'static str);
#[async_trait]
impl Interceptor for DenyAll {
    fn name(&self) -> &str {
        "deny"
    }
    async fn inspect(&self, _c: &MsgContext, _m: &Message) -> Decision {
        Decision::Deny {
            code: 1,
            reason: self.0.into(),
        }
    }
}

struct RecordCalled(Arc<AtomicBool>);
#[async_trait]
impl Interceptor for RecordCalled {
    fn name(&self) -> &str {
        "record"
    }
    async fn inspect(&self, _c: &MsgContext, _m: &Message) -> Decision {
        self.0.store(true, Ordering::SeqCst);
        Decision::Allow
    }
}

struct Panic;
#[async_trait]
impl Interceptor for Panic {
    fn name(&self) -> &str {
        "panic"
    }
    async fn inspect(&self, _c: &MsgContext, _m: &Message) -> Decision {
        panic!("boom");
    }
}

#[tokio::test]
async fn all_allow_is_allow() {
    let chain = InterceptorChain::new(vec![Box::new(AllowAll), Box::new(AllowAll)]);
    let m = msg();
    assert_eq!(chain.run(&ctx(&m), &m).await, Decision::Allow);
}

#[tokio::test]
async fn first_deny_short_circuits() {
    let called = Arc::new(AtomicBool::new(false));
    let chain = InterceptorChain::new(vec![
        Box::new(DenyAll("no")),
        Box::new(RecordCalled(called.clone())),
    ]);
    let m = msg();
    assert!(matches!(
        chain.run(&ctx(&m), &m).await,
        Decision::Deny { .. }
    ));
    assert!(
        !called.load(Ordering::SeqCst),
        "later interceptor must not run"
    );
}

#[tokio::test]
async fn panic_becomes_deny() {
    let chain = InterceptorChain::new(vec![Box::new(Panic)]);
    let m = msg();
    assert!(matches!(
        chain.run(&ctx(&m), &m).await,
        Decision::Deny {
            code: PANIC_DENY_CODE,
            ..
        }
    ));
}
