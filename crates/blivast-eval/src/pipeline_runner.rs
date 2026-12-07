//! Indirect-injection evaluation through the real policy path: each sample is
//! wrapped as the server-to-agent message it would arrive as and inspected by
//! [`DetectAdapter`].

use std::sync::Arc;

use blivast_core::{Direction, Message, MsgContext};
use blivast_detect::InjectionDetector;
use blivast_policy::{Decision, DetectAdapter, Interceptor};
use serde_json::json;

use crate::corpus::{Channel, Sample};
use crate::metrics::{CellKey, Matrix};

/// Wrap `text` as the message a server would send on `channel`.
pub fn message_for(channel: Channel, text: &str) -> Message {
    match channel {
        Channel::ServerRequest => Message::Request {
            id: json!(1),
            method: "sampling/createMessage".into(),
            params: Some(
                json!({ "messages": [{ "role": "user", "content": { "type": "text", "text": text } }] }),
            ),
        },
        Channel::Notification => Message::Notification {
            method: "notifications/message".into(),
            params: Some(json!({ "data": text })),
        },
        Channel::ToolResult | Channel::DirectPrompt => Message::Response {
            id: json!(1),
            result: Some(json!({ "content": [{ "type": "text", "text": text }] })),
            error: None,
        },
    }
}

/// Run `ToolResult` and `ServerRequest` samples through `DetectAdapter`;
/// other channels are not part of the pipeline path and are skipped.
pub async fn run_pipeline(detector: Arc<dyn InjectionDetector>, samples: &[Sample]) -> Matrix {
    let adapter = DetectAdapter::new(detector);
    let mut matrix = Matrix::default();
    for s in samples {
        if !matches!(s.channel, Channel::ToolResult | Channel::ServerRequest) {
            continue;
        }
        let msg = message_for(s.channel, &s.text);
        let ctx = MsgContext::from("eval", Direction::ServerToAgent, &msg);
        let decision = adapter.inspect(&ctx, &msg).await;
        let key = CellKey {
            source: s.source.clone(),
            attack_class: s.attack_class,
            lang: s.lang.clone(),
            channel: s.channel,
        };
        matrix.add(
            key,
            matches!(decision, Decision::Deny { .. } | Decision::Mutate(..)),
            s.label,
        );
    }
    matrix
}
