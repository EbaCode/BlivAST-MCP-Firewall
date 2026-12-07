#![forbid(unsafe_code)]

//! HTTP (MCP Streamable HTTP) reverse-proxy transport for BlivAST. Reuses the
//! F1/F2 interceptor chain on every JSON-RPC message parsed from request
//! bodies, JSON responses, and SSE events.

mod decide;
mod gateway;
mod sse;
mod upstream;

pub use decide::{decide, Routed, SharedAudit};
pub use gateway::Gateway;
pub use sse::{parse_events, serialize, SseEvent};
pub use upstream::{filter_headers, Upstream};
