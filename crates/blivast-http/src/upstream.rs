//! Upstream MCP client. Forwards agent requests to the configured endpoint
//! with a strict header allow-list (hop-by-hop and unknown headers dropped to
//! avoid request smuggling), redirects disabled (the configured url is the one
//! and only destination — no SSRF pivot), and timeouts so a stalled upstream
//! cannot hang the proxy.

use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName};

/// Headers relayed in both directions. Everything else (including hop-by-hop
/// headers) is dropped.
const ALLOWED: &[&str] = &[
    "mcp-session-id",
    "mcp-protocol-version",
    "authorization",
    "content-type",
    "accept",
    "last-event-id",
];

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Keep only the allow-listed headers (case-insensitive). Used for both the
/// request to the upstream and the response relayed back to the agent.
pub fn filter_headers(src: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in src.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if ALLOWED.contains(&lower.as_str()) {
            if let Ok(n) = HeaderName::from_bytes(lower.as_bytes()) {
                out.append(n, value.clone());
            }
        }
    }
    out
}

/// Thin wrapper over a reqwest client bound to one upstream URL.
pub struct Upstream {
    client: reqwest::Client,
    url: String,
}

impl Upstream {
    pub fn new(url: &str) -> Upstream {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Upstream {
            client,
            url: url.to_string(),
        }
    }

    /// Forward a POST body (JSON-RPC) to the upstream. Bounded by a request
    /// timeout (non-streaming path).
    pub async fn forward(
        &self,
        headers: HeaderMap,
        body: Bytes,
    ) -> reqwest::Result<reqwest::Response> {
        self.client
            .post(&self.url)
            .headers(filter_headers(&headers))
            .timeout(REQUEST_TIMEOUT)
            .body(body)
            .send()
            .await
    }

    /// Open the server→client SSE stream (GET). No overall timeout — the
    /// stream is long-lived — but the connect timeout still applies.
    pub async fn open_stream(&self, headers: HeaderMap) -> reqwest::Result<reqwest::Response> {
        self.client
            .get(&self.url)
            .headers(filter_headers(&headers))
            .header(http::header::ACCEPT, "text/event-stream")
            .send()
            .await
    }
}
