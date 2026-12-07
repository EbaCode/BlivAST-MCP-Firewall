//! The upstream client must NOT follow redirects — a hostile upstream cannot
//! pivot BlivAST into fetching an attacker-chosen (e.g. internal) address.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use blivast_audit::{AuditEntryInput, AuditError, AuditSink};
use blivast_config::{Mode, PolicyCfg, ServerCfg, Transport};
use blivast_http::Gateway;
use blivast_policy::InterceptorChain;

struct MemSink;
impl AuditSink for MemSink {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        Ok(())
    }
}

type Hit = Arc<Mutex<bool>>;

async fn redirecter() -> impl IntoResponse {
    (
        axum::http::StatusCode::FOUND,
        [(axum::http::header::LOCATION, "/secret")],
        "",
    )
}
async fn secret(State(hit): State<Hit>) -> impl IntoResponse {
    *hit.lock().unwrap() = true;
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"leaked\":true}}"
}

#[tokio::test]
async fn upstream_redirect_is_not_followed() {
    let hit: Hit = Arc::new(Mutex::new(false));
    let app = Router::new()
        .route("/", post(redirecter))
        .route("/secret", get(secret).post(secret))
        .with_state(hit.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let up = format!("http://{addr}/");

    let cfg = ServerCfg {
        name: "r".into(),
        transport: Transport::Http,
        cmd: vec![],
        url: Some(up),
        listen: None,
        auth: None,
        tls: None,
        policy: PolicyCfg {
            mode: Mode::Enforce,
            allow_tools: None,
            deny_paths: vec![],
            injection: None,
        },
    };
    let gw = Gateway::new(&cfg, InterceptorChain::new(vec![]), MemSink).unwrap();
    let gl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gaddr = gl.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(gl, gw.router()).await.unwrap() });

    let _ = reqwest::Client::new()
        .post(format!("http://{gaddr}/"))
        .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}))
        .send()
        .await
        .unwrap();

    assert!(
        !*hit.lock().unwrap(),
        "BlivAST must not follow the upstream redirect to /secret"
    );
}
