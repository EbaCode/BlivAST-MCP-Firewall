use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use blivast_audit::{AuditEntryInput, AuditError, AuditSink};
use blivast_config::{AuthCfg, Mode, PolicyCfg, ServerCfg, Transport};
use blivast_http::Gateway;
use blivast_policy::InterceptorChain;
use serde_json::{json, Value};

struct MemSink;
impl AuditSink for MemSink {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        Ok(())
    }
}

/// Records whether the upstream was hit and whether it saw an Authorization header.
type Seen = Arc<Mutex<(bool, bool)>>;

async fn upstream(
    State(seen): State<Seen>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Json<Value> {
    let mut g = seen.lock().unwrap();
    g.0 = true;
    g.1 = headers.contains_key("authorization");
    Json(json!({"jsonrpc":"2.0","id":req.get("id"),"result":{"ok":true}}))
}

async fn spawn_upstream() -> (String, Seen) {
    let seen: Seen = Arc::new(Mutex::new((false, false)));
    let app = Router::new()
        .route("/", post(upstream))
        .with_state(seen.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/"), seen)
}

async fn spawn_gateway(url: &str) -> String {
    let cfg = ServerCfg {
        name: "r".into(),
        transport: Transport::Http,
        cmd: vec![],
        url: Some(url.into()),
        listen: None,
        auth: Some(AuthCfg {
            bearer_tokens: vec!["secret-token".into()],
        }),
        tls: None,
        policy: PolicyCfg {
            mode: Mode::Enforce,
            allow_tools: None,
            deny_paths: vec![],
            injection: None,
        },
    };
    let gw = Gateway::new(&cfg, InterceptorChain::new(vec![]), MemSink).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, gw.router()).await.unwrap() });
    format!("http://{addr}/")
}

fn req() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}})
}

#[tokio::test]
async fn missing_token_is_401_and_upstream_not_hit() {
    let (up, seen) = spawn_upstream().await;
    let gw = spawn_gateway(&up).await;
    let resp = reqwest::Client::new()
        .post(&gw)
        .json(&req())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(
        !seen.lock().unwrap().0,
        "unauthenticated request must not reach upstream"
    );
}

#[tokio::test]
async fn wrong_token_is_401() {
    let (up, _seen) = spawn_upstream().await;
    let gw = spawn_gateway(&up).await;
    let resp = reqwest::Client::new()
        .post(&gw)
        .bearer_auth("wrong")
        .json(&req())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn lowercase_bearer_scheme_accepted() {
    let (up, seen) = spawn_upstream().await;
    let gw = spawn_gateway(&up).await;
    let resp = reqwest::Client::new()
        .post(&gw)
        .header("authorization", "bearer secret-token")
        .json(&req())
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "RFC-valid lowercase scheme must be accepted"
    );
    assert!(seen.lock().unwrap().0);
}

#[tokio::test]
async fn valid_token_forwards_and_strips_credential() {
    let (up, seen) = spawn_upstream().await;
    let gw = spawn_gateway(&up).await;
    let resp = reqwest::Client::new()
        .post(&gw)
        .bearer_auth("secret-token")
        .json(&req())
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let g = seen.lock().unwrap();
    assert!(g.0, "authenticated request must reach upstream");
    assert!(
        !g.1,
        "BlivAST token must be stripped before forwarding upstream"
    );
}
