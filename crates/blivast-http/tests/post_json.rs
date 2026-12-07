use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use blivast_audit::{AuditEntryInput, AuditError, AuditSink};
use blivast_config::{Mode, PolicyCfg, ServerCfg, Transport};
use blivast_http::Gateway;
use blivast_policy::{InterceptorChain, ScopeTools};
use serde_json::{json, Value};

struct MemSink;
impl AuditSink for MemSink {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        Ok(())
    }
}

type Seen = Arc<Mutex<Vec<String>>>;

async fn upstream_echo(
    State(seen): State<Seen>,
    Json(req): Json<Value>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Some(name) = req.pointer("/params/name").and_then(|v| v.as_str()) {
        seen.lock().unwrap().push(name.to_string());
    }
    let body = json!({"jsonrpc":"2.0","id":req.get("id"),"result":{"echo":req.get("params")}});
    // Upstream sets a session header the agent must receive back.
    ([("mcp-session-id", "sess-123")], Json(body)).into_response()
}

async fn spawn_upstream() -> (String, Seen) {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/", post(upstream_echo))
        .with_state(seen.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/"), seen)
}

async fn spawn_gateway(url: &str) -> String {
    let cfg = ServerCfg {
        name: "remote".into(),
        transport: Transport::Http,
        cmd: vec![],
        url: Some(url.to_string()),
        listen: None,
        auth: None,
        tls: None,
        policy: PolicyCfg {
            mode: Mode::Enforce,
            allow_tools: Some(vec!["read".into()]),
            deny_paths: vec![],
            injection: None,
        },
    };
    let chain = InterceptorChain::new(vec![Box::new(ScopeTools::new(Some(vec!["read".into()])))]);
    let gw = Gateway::new(&cfg, chain, MemSink).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, gw.router()).await.unwrap() });
    format!("http://{addr}/")
}

fn call(id: u32, tool: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":tool}})
}

#[tokio::test]
async fn allowed_tool_forwarded_denied_blocked() {
    let (up_url, seen) = spawn_upstream().await;
    let gw_url = spawn_gateway(&up_url).await;
    let client = reqwest::Client::new();

    // allowed -> forwarded + echoed, and the upstream session header is relayed
    let resp1 = client
        .post(&gw_url)
        .json(&call(1, "read"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp1
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok()),
        Some("sess-123"),
        "upstream session header must be relayed to the agent"
    );
    let r1: Value = resp1.json().await.unwrap();
    assert!(
        r1.pointer("/result/echo").is_some(),
        "allowed call should be echoed: {r1}"
    );

    // denied -> JSON-RPC error, upstream never saw it
    let r2: Value = client
        .post(&gw_url)
        .json(&call(2, "nope"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r2.pointer("/error/code").and_then(|v| v.as_i64()),
        Some(-32001),
        "denied: {r2}"
    );

    let names = seen.lock().unwrap().clone();
    assert!(names.contains(&"read".to_string()));
    assert!(
        !names.contains(&"nope".to_string()),
        "upstream must not see a denied tool"
    );
}
