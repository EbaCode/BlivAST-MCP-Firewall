//! TLS termination: the gateway serves HTTPS from a cert/key and still brokers
//! MCP through the chain. Uses a self-signed cert generated at test time.

use axum::routing::post;
use axum::{Json, Router};
use blivast_audit::{AuditEntryInput, AuditError, AuditSink};
use blivast_config::{Mode, PolicyCfg, ServerCfg, TlsCfg, Transport};
use blivast_http::Gateway;
use blivast_policy::InterceptorChain;
use serde_json::{json, Value};

struct MemSink;
impl AuditSink for MemSink {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        Ok(())
    }
}

async fn upstream(Json(req): Json<Value>) -> Json<Value> {
    Json(json!({"jsonrpc":"2.0","id":req.get("id"),"result":{"ok":true}}))
}

async fn spawn_upstream() -> String {
    let app = Router::new().route("/", post(upstream));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}/")
}

#[tokio::test]
async fn gateway_serves_https() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Self-signed cert for localhost.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let up = spawn_upstream().await;
    let cfg = ServerCfg {
        name: "r".into(),
        transport: Transport::Http,
        cmd: vec![],
        url: Some(up),
        listen: None,
        auth: None,
        tls: Some(TlsCfg {
            cert: cert_path.clone(),
            key: key_path.clone(),
        }),
        policy: PolicyCfg {
            mode: Mode::Enforce,
            allow_tools: None,
            deny_paths: vec![],
            injection: None,
        },
    };
    let gw = Gateway::new(&cfg, InterceptorChain::new(vec![]), MemSink).unwrap();

    // Bind an ephemeral port and serve TLS (mirrors Gateway::serve's TLS path).
    let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert_path, &key_path)
        .await
        .unwrap();
    let std_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = std_l.local_addr().unwrap();
    std_l.set_nonblocking(true).unwrap();
    let router = gw.router();
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(std_l, config)
            .serve(router.into_make_service())
            .await
            .unwrap()
    });

    // HTTPS request, accepting the self-signed cert.
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let r: Value = client
        .post(format!("https://{addr}/"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r.pointer("/result/ok"),
        Some(&Value::Bool(true)),
        "HTTPS request should be brokered: {r}"
    );
}
