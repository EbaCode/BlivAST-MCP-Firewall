//! The MCP Streamable HTTP gateway: an axum app that brokers every JSON-RPC
//! message between the agent and the upstream MCP server through the
//! interceptor chain. SSE is inspected **incrementally** (bounded memory, no
//! full-stream buffering), upstream status and the session header are relayed,
//! and oversized bodies are rejected at the framing layer.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use blivast_audit::AuditSink;
use blivast_config::{Mode, ServerCfg};
use blivast_core::Direction;
use blivast_policy::InterceptorChain;
use futures::StreamExt;

use crate::decide::{decide, Routed, SharedAudit};
use crate::sse::{parse_events, serialize, SseEvent};
use crate::upstream::{filter_headers, Upstream};

const DEFAULT_MAX_BODY: usize = 8 * 1024 * 1024;

struct GatewayState {
    chain: InterceptorChain,
    audit: SharedAudit,
    upstream: Upstream,
    server: String,
    mode: Mode,
    max_body: usize,
    /// When `Some`, a request must present `Authorization: Bearer <token>`
    /// with a listed token; the token is stripped before forwarding upstream.
    bearer_tokens: Option<Vec<String>>,
    /// When `Some((cert, key))`, the gateway terminates TLS.
    tls: Option<(std::path::PathBuf, std::path::PathBuf)>,
    /// Throttle for auditing unauthenticated denials (ms since epoch of the
    /// last recorded auth-deny), so anonymous floods can't inflate the log or
    /// hammer the shared audit lock.
    last_auth_deny_ms: std::sync::atomic::AtomicU64,
}

/// Constant-time equality over EQUAL-LENGTH inputs (no early exit in the loop).
/// Length is not hidden — the length check short-circuits — which is acceptable
/// for high-entropy bearer tokens.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub struct Gateway {
    state: Arc<GatewayState>,
}

impl Gateway {
    pub fn new(
        cfg: &ServerCfg,
        chain: InterceptorChain,
        audit: impl AuditSink + Send + 'static,
    ) -> anyhow::Result<Gateway> {
        let url = cfg
            .url
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("http server '{}' has no url", cfg.name))?;
        Ok(Gateway {
            state: Arc::new(GatewayState {
                chain,
                audit: Mutex::new(Box::new(audit)),
                upstream: Upstream::new(url),
                server: cfg.name.clone(),
                mode: cfg.policy.mode,
                max_body: DEFAULT_MAX_BODY,
                bearer_tokens: cfg.auth.as_ref().map(|a| a.bearer_tokens.clone()),
                tls: cfg.tls.as_ref().map(|t| (t.cert.clone(), t.key.clone())),
                last_auth_deny_ms: std::sync::atomic::AtomicU64::new(0),
            }),
        })
    }

    /// Override the request-body cap (bytes). Builder; call before `router`/`serve`.
    pub fn with_max_body(mut self, max_body: usize) -> Gateway {
        if let Some(state) = Arc::get_mut(&mut self.state) {
            state.max_body = max_body;
        }
        self
    }

    pub fn router(self) -> Router {
        let max = self.state.max_body;
        Router::new()
            .route("/", post(post_handler).get(get_handler))
            .layer(DefaultBodyLimit::max(max))
            .with_state(self.state)
    }

    pub async fn serve(self, listen: SocketAddr) -> anyhow::Result<()> {
        let tls = self.state.tls.clone();
        match tls {
            Some((cert, key)) => {
                // Install a process-default crypto provider once (idempotent).
                let _ = rustls::crypto::ring::default_provider().install_default();
                let config =
                    axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await?;
                axum_server::bind_rustls(listen, config)
                    .serve(self.router().into_make_service())
                    .await?;
            }
            None => {
                let listener = tokio::net::TcpListener::bind(listen).await?;
                axum::serve(listener, self.router()).await?;
            }
        }
        Ok(())
    }
}

fn json_response(status: StatusCode, extra: HeaderMap, line: String) -> Response {
    let mut resp = (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        line,
    )
        .into_response();
    for (k, v) in extra.iter() {
        resp.headers_mut().append(k.clone(), v.clone());
    }
    resp
}

fn json_error(code: i64, msg: &str) -> Response {
    json_response(StatusCode::OK, HeaderMap::new(), error_line(code, msg))
}

async fn post_handler(
    State(st): State<Arc<GatewayState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(rejection) = authenticate(&st, &headers) {
        return rejection;
    }
    // axum already rejected bodies larger than max_body at the framing layer.
    let line = String::from_utf8_lossy(&body);

    let routed = decide(
        &st.chain,
        &st.audit,
        &st.server,
        Direction::AgentToServer,
        st.mode,
        &line,
    )
    .await;
    let forward_line = match routed {
        Routed::Forward(l) => l,
        Routed::ReplyToAgent(l) => return json_error_line(l),
        Routed::Drop => return StatusCode::ACCEPTED.into_response(),
    };

    let resp = match st
        .upstream
        .forward(strip_auth(&st, headers), Bytes::from(forward_line))
        .await
    {
        Ok(r) => r,
        Err(e) => return json_error(-32010, &format!("upstream error: {e}")),
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
    let relay_headers = filter_headers(resp.headers());
    let ctype = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if ctype.contains("text/event-stream") {
        return sse_stream_response(st, status, relay_headers, resp);
    }

    // JSON response: cap by content-length when known.
    if resp
        .content_length()
        .is_some_and(|n| n as usize > st.max_body)
    {
        return json_error(-32010, "upstream response too large (fail-closed)");
    }
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return json_error(-32010, &format!("upstream read error: {e}")),
    };
    let body = String::from_utf8_lossy(&bytes);
    let out = match decide(
        &st.chain,
        &st.audit,
        &st.server,
        Direction::ServerToAgent,
        st.mode,
        &body,
    )
    .await
    {
        Routed::Forward(l) | Routed::ReplyToAgent(l) => l,
        Routed::Drop => String::new(),
    };
    json_response(status, relay_headers, out)
}

async fn get_handler(State(st): State<Arc<GatewayState>>, headers: HeaderMap) -> Response {
    if let Some(rejection) = authenticate(&st, &headers) {
        return rejection;
    }
    let resp = match st.upstream.open_stream(strip_auth(&st, headers)).await {
        Ok(r) => r,
        Err(e) => return json_error(-32010, &format!("upstream error: {e}")),
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
    let relay_headers = filter_headers(resp.headers());
    sse_stream_response(st, status, relay_headers, resp)
}

/// Stream the upstream SSE response, inspecting each event's JSON-RPC payload
/// incrementally and emitting the (possibly error-replaced) events as they
/// arrive. Never buffers the whole stream.
fn sse_stream_response(
    st: Arc<GatewayState>,
    status: StatusCode,
    relay_headers: HeaderMap,
    resp: reqwest::Response,
) -> Response {
    let stream = async_stream::stream! {
        let mut buf = String::new();
        let mut upstream = resp.bytes_stream();
        while let Some(chunk) = upstream.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(_) => break, // upstream stream error -> end the agent stream
            };
            buf.push_str(&String::from_utf8_lossy(&chunk));
            let (events, rest) = parse_events(&buf);
            buf = rest;
            for ev in events {
                let out = inspect_event(&st, ev).await;
                yield Ok::<Bytes, std::io::Error>(Bytes::from(out));
            }
        }
        // Flush a trailing, unterminated event so a real final message is not lost.
        if !buf.trim().is_empty() {
            let (events, _) = parse_events(&format!("{buf}\n\n"));
            for ev in events {
                let out = inspect_event(&st, ev).await;
                yield Ok::<Bytes, std::io::Error>(Bytes::from(out));
            }
        }
    };

    let mut resp = (
        status,
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(stream),
    )
        .into_response();
    for (k, v) in relay_headers.iter() {
        resp.headers_mut().append(k.clone(), v.clone());
    }
    resp
}

async fn inspect_event(st: &GatewayState, ev: SseEvent) -> String {
    let routed = decide(
        &st.chain,
        &st.audit,
        &st.server,
        Direction::ServerToAgent,
        st.mode,
        &ev.data,
    )
    .await;
    match routed {
        Routed::Forward(l) | Routed::ReplyToAgent(l) => serialize(&SseEvent {
            event: ev.event,
            data: l,
            id: ev.id,
        }),
        Routed::Drop => String::new(),
    }
}

fn json_error_line(line: String) -> Response {
    json_response(StatusCode::OK, HeaderMap::new(), line)
}

/// Returns `Some(401 response)` when the request is not authenticated, `None`
/// when auth is disabled or the token is valid. Fails closed on a missing or
/// unlisted token, and audits the rejection.
fn authenticate(st: &GatewayState, headers: &HeaderMap) -> Option<Response> {
    let tokens = st.bearer_tokens.as_ref()?; // None => auth disabled
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(bearer_credential);
    let ok = presented.is_some_and(|t| tokens.iter().any(|allowed| ct_eq(allowed, t)));
    if ok {
        return None;
    }
    audit_auth_deny(st);
    Some(
        (
            StatusCode::UNAUTHORIZED,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            error_line(-32001, "unauthenticated"),
        )
            .into_response(),
    )
}

/// Remove the BlivAST bearer credential before forwarding upstream (when auth
/// is enabled) so the agent↔BlivAST token is never leaked to the upstream.
fn strip_auth(st: &GatewayState, mut headers: HeaderMap) -> HeaderMap {
    if st.bearer_tokens.is_some() {
        headers.remove(axum::http::header::AUTHORIZATION);
    }
    headers
}

/// Extract the credential from an `Authorization` header value, matching the
/// scheme case-insensitively (RFC 7235) — e.g. `Bearer x` or `bearer x`.
fn bearer_credential(value: &str) -> Option<&str> {
    let (scheme, cred) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(cred)
    } else {
        None
    }
}

/// Audit an unauthenticated denial, throttled to at most once per second so an
/// anonymous flood cannot inflate the hash-chained log or contend the lock.
fn audit_auth_deny(st: &GatewayState) {
    use std::sync::atomic::Ordering;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let last = st.last_auth_deny_ms.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 1000 {
        return; // throttled
    }
    st.last_auth_deny_ms.store(now, Ordering::Relaxed);
    // Recover a poisoned lock so a denial is still recorded.
    let mut sink = match st.audit.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let _ = sink.record(blivast_audit::AuditEntryInput {
        ts: format!("{now}"),
        server: st.server.clone(),
        direction: "AgentToServer".into(),
        method: None,
        tool: None,
        decision: "Deny".into(),
        reason: Some("unauthenticated".into()),
    });
}

fn error_line(code: i64, msg: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":{code},"message":{}}}}}"#,
        serde_json::to_string(msg).unwrap_or_else(|_| "\"error\"".into())
    )
}
