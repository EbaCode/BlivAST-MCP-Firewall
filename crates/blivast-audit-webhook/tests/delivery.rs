use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use blivast_audit::{AuditEntryInput, AuditSink};
use blivast_audit_webhook::WebhookSink;
use serde_json::Value;

type Received = Arc<Mutex<Vec<Value>>>;

async fn collect(State(rx): State<Received>, Json(body): Json<Value>) -> &'static str {
    rx.lock().unwrap().push(body);
    "ok"
}

#[tokio::test]
async fn forwards_records_to_endpoint() {
    let received: Received = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/", post(collect))
        .with_state(received.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let mut sink = WebhookSink::new(&format!("http://{addr}/"));
    sink.record(AuditEntryInput {
        ts: "t".into(),
        server: "fs".into(),
        direction: "ServerToAgent".into(),
        method: None,
        tool: None,
        decision: "Deny".into(),
        reason: Some("injection suspected: x".into()),
    })
    .unwrap();

    // Delivery is async off the request path; give the drain task a moment.
    for _ in 0..50 {
        if !received.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let got = received.lock().unwrap();
    assert_eq!(got.len(), 1, "one record should reach the endpoint");
    assert_eq!(got[0]["decision"], "Deny");
    assert_eq!(got[0]["server"], "fs");
}
