use blivast_audit::{AuditEntryInput, AuditError, AuditSink};
use blivast_config::{Mode, PolicyCfg, ServerCfg, Transport};
use blivast_http::Gateway;
use blivast_policy::InterceptorChain;
use serde_json::{json, Value};

struct MemSink;
impl AuditSink for MemSink {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        Ok(())
    }
}

fn cfg(url: &str) -> ServerCfg {
    ServerCfg {
        name: "remote".into(),
        transport: Transport::Http,
        cmd: vec![],
        url: Some(url.into()),
        listen: None,
        auth: None,
        tls: None,
        policy: PolicyCfg {
            mode: Mode::Enforce,
            allow_tools: None,
            deny_paths: vec![],
            injection: None,
        },
    }
}

async fn serve(gw: Gateway) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, gw.router()).await.unwrap() });
    format!("http://{addr}/")
}

#[tokio::test]
async fn oversized_body_fails_closed() {
    // tiny cap; upstream url is never reached because the cap trips first.
    let gw = Gateway::new(
        &cfg("http://127.0.0.1:1/"),
        InterceptorChain::new(vec![]),
        MemSink,
    )
    .unwrap()
    .with_max_body(16);
    let url = serve(gw).await;
    let big = "x".repeat(1024);
    let resp = reqwest::Client::new()
        .post(&url)
        .body(big)
        .send()
        .await
        .unwrap();
    // Rejected at the framing layer before the whole body is buffered.
    assert_eq!(resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn upstream_down_errors_and_listener_survives() {
    // port 1 is not listening -> connection refused.
    let gw = Gateway::new(
        &cfg("http://127.0.0.1:1/"),
        InterceptorChain::new(vec![]),
        MemSink,
    )
    .unwrap();
    let url = serve(gw).await;
    let client = reqwest::Client::new();
    let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}});

    let r1: Value = client
        .post(&url)
        .json(&req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r1.pointer("/error/code").and_then(|v| v.as_i64()),
        Some(-32010),
        "{r1}"
    );

    // listener still serves a second request (didn't crash)
    let r2: Value = client
        .post(&url)
        .json(&req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r2.pointer("/error/code").and_then(|v| v.as_i64()),
        Some(-32010),
        "{r2}"
    );
}
