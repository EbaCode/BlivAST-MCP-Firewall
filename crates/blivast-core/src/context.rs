use serde_json::Value;

use crate::message::Message;

/// Direction a message is travelling through the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    AgentToServer,
    ServerToAgent,
}

/// Context extracted from a message for policy evaluation.
#[derive(Debug, Clone)]
pub struct MsgContext {
    pub server: String,
    pub direction: Direction,
    pub method: Option<String>,
    pub tool: Option<String>,
    pub request_id: Option<Value>,
}

impl MsgContext {
    /// Build a context from a message. `tool` is populated only when the
    /// method is `tools/call`, read from `params.name`.
    pub fn from(server: &str, direction: Direction, msg: &Message) -> MsgContext {
        let (method, params, request_id) = match msg {
            Message::Request { id, method, params } => {
                (Some(method.clone()), params.as_ref(), Some(id.clone()))
            }
            Message::Notification { method, params } => {
                (Some(method.clone()), params.as_ref(), None)
            }
            Message::Response { id, .. } => (None, None, Some(id.clone())),
        };

        let tool = if method.as_deref() == Some("tools/call") {
            params
                .and_then(|p| p.get("name"))
                .and_then(|n| n.as_str())
                .map(String::from)
        } else {
            None
        };

        MsgContext {
            server: server.to_string(),
            direction,
            method,
            tool,
            request_id,
        }
    }
}
