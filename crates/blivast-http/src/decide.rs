//! Per-message decision, identical in semantics to the stdio proxy's `route`:
//! parse → context → interceptor chain → audit → forward / deny-synth, all
//! fail-closed. Shared by the POST and SSE handlers; parity with stdio is
//! guarded by a dedicated test.

use std::sync::Mutex;

use blivast_audit::{AuditEntryInput, AuditSink};
use blivast_config::Mode;
use blivast_core::{Direction, Message, MsgContext, RpcError, Value};
use blivast_policy::{Decision, InterceptorChain};

/// Shared audit sink: a boxed sink behind a std mutex. The lock is held only
/// around `record` (never across `chain.run`), so request processing is not
/// globally serialized on it.
pub type SharedAudit = Mutex<Box<dyn AuditSink + Send>>;

const MALFORMED_CODE: i64 = -32700;
const AUDIT_FAIL_CODE: i64 = -32003;

/// What to do with a message after inspection.
#[derive(Debug)]
pub enum Routed {
    /// Send downstream (to upstream for agent→server, to agent for server→agent).
    Forward(String),
    /// Send a synthesized JSON-RPC error back to the agent.
    ReplyToAgent(String),
    /// Drop silently (a denied notification with no id).
    Drop,
}

pub async fn decide(
    chain: &InterceptorChain,
    sink: &SharedAudit,
    server: &str,
    direction: Direction,
    mode: Mode,
    line: &str,
) -> Routed {
    let msg = match Message::parse(line) {
        Ok(m) => m,
        Err(_) => {
            let _ = audit(
                sink,
                server,
                direction,
                None,
                None,
                "Deny",
                Some("malformed frame"),
            );
            return Routed::ReplyToAgent(error_response(
                &Value::Null,
                MALFORMED_CODE,
                "malformed frame",
            ));
        }
    };

    let ctx = MsgContext::from(server, direction, &msg);
    match chain.run(&ctx, &msg).await {
        Decision::Allow => {
            forward_audited(sink, server, &ctx, direction, "Allow", None, msg.to_line())
        }
        Decision::Mutate(new) => {
            forward_audited(sink, server, &ctx, direction, "Mutate", None, new.to_line())
        }
        Decision::Deny { code, reason } => {
            if mode == Mode::Monitor {
                let _ = audit(
                    sink,
                    server,
                    direction,
                    ctx.method.as_deref(),
                    ctx.tool.as_deref(),
                    "Monitor(would-deny)",
                    Some(&reason),
                );
                return Routed::Forward(msg.to_line());
            }
            let _ = audit(
                sink,
                server,
                direction,
                ctx.method.as_deref(),
                ctx.tool.as_deref(),
                "Deny",
                Some(&reason),
            );
            match ctx.request_id {
                Some(id) => Routed::ReplyToAgent(error_response(&id, code, &reason)),
                None => Routed::Drop,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn forward_audited(
    sink: &SharedAudit,
    server: &str,
    ctx: &MsgContext,
    direction: Direction,
    decision: &str,
    reason: Option<&str>,
    payload: String,
) -> Routed {
    match audit(
        sink,
        server,
        direction,
        ctx.method.as_deref(),
        ctx.tool.as_deref(),
        decision,
        reason,
    ) {
        Ok(()) => Routed::Forward(payload),
        Err(_) => match &ctx.request_id {
            Some(id) => Routed::ReplyToAgent(error_response(
                id,
                AUDIT_FAIL_CODE,
                "blocked: audit write failed (fail-closed)",
            )),
            None => Routed::Drop,
        },
    }
}

fn error_response(id: &Value, code: i64, reason: &str) -> String {
    Message::Response {
        id: id.clone(),
        result: None,
        error: Some(RpcError {
            code,
            message: reason.to_string(),
            data: None,
        }),
    }
    .to_line()
}

#[allow(clippy::too_many_arguments)]
fn audit(
    sink: &SharedAudit,
    server: &str,
    direction: Direction,
    method: Option<&str>,
    tool: Option<&str>,
    decision: &str,
    reason: Option<&str>,
) -> Result<(), blivast_audit::AuditError> {
    let dir = match direction {
        Direction::AgentToServer => "AgentToServer",
        Direction::ServerToAgent => "ServerToAgent",
    };
    // Lock held only for the record call, never across chain.run.
    let mut guard = sink
        .lock()
        .map_err(|_| blivast_audit::AuditError::Io("audit mutex poisoned".into()))?;
    guard.record(AuditEntryInput {
        ts: now_ts(),
        server: server.to_string(),
        direction: dir.to_string(),
        method: method.map(String::from),
        tool: tool.map(String::from),
        decision: decision.to_string(),
        reason: reason.map(String::from),
    })
}

fn now_ts() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:09}", d.as_secs(), d.subsec_nanos())
}
