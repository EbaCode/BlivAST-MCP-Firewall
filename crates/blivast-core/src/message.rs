use serde_json::{json, Value};

use crate::error::CoreError;

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

/// A JSON-RPC 2.0 message: request, response, or notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Request {
        id: Value,
        method: String,
        params: Option<Value>,
    },
    Response {
        id: Value,
        result: Option<Value>,
        error: Option<RpcError>,
    },
    Notification {
        method: String,
        params: Option<Value>,
    },
}

impl Message {
    /// Parse one JSON-RPC message from a single JSON object string.
    ///
    /// Variant discrimination: a `method` field with an `id` is a Request,
    /// a `method` field without an `id` is a Notification, and the absence
    /// of `method` (with `result`/`error`) is a Response.
    pub fn parse(line: &str) -> Result<Message, CoreError> {
        let v: Value = serde_json::from_str(line).map_err(|e| CoreError::Parse(e.to_string()))?;
        let obj = v
            .as_object()
            .ok_or_else(|| CoreError::Parse("not a JSON object".into()))?;

        let method = obj.get("method").and_then(|m| m.as_str()).map(String::from);
        let id = obj.get("id").cloned();

        match (method, id) {
            (Some(method), Some(id)) => Ok(Message::Request {
                id,
                method,
                params: obj.get("params").cloned(),
            }),
            (Some(method), None) => Ok(Message::Notification {
                method,
                params: obj.get("params").cloned(),
            }),
            (None, Some(id)) => Ok(Message::Response {
                id,
                result: obj.get("result").cloned(),
                error: obj.get("error").map(parse_rpc_error).transpose()?,
            }),
            (None, None) => Err(CoreError::Parse("message has neither method nor id".into())),
        }
    }

    /// Serialize to a single-line JSON string (no trailing newline).
    pub fn to_line(&self) -> String {
        let v = match self {
            Message::Request { id, method, params } => json!({
                "jsonrpc": "2.0", "id": id, "method": method, "params": params,
            }),
            Message::Response { id, result, error } => {
                let mut m = serde_json::Map::new();
                m.insert("jsonrpc".into(), json!("2.0"));
                m.insert("id".into(), id.clone());
                if let Some(r) = result {
                    m.insert("result".into(), r.clone());
                }
                if let Some(e) = error {
                    m.insert("error".into(), rpc_error_to_value(e));
                }
                Value::Object(m)
            }
            Message::Notification { method, params } => json!({
                "jsonrpc": "2.0", "method": method, "params": params,
            }),
        };
        serde_json::to_string(&v).expect("Value serialization is infallible")
    }
}

fn parse_rpc_error(v: &Value) -> Result<RpcError, CoreError> {
    let obj = v
        .as_object()
        .ok_or_else(|| CoreError::Parse("error is not an object".into()))?;
    Ok(RpcError {
        code: obj.get("code").and_then(|c| c.as_i64()).unwrap_or(0),
        message: obj
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or_default()
            .to_string(),
        data: obj.get("data").cloned(),
    })
}

fn rpc_error_to_value(e: &RpcError) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("code".into(), json!(e.code));
    m.insert("message".into(), json!(e.message));
    if let Some(d) = &e.data {
        m.insert("data".into(), d.clone());
    }
    Value::Object(m)
}
