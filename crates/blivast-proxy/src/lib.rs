#![forbid(unsafe_code)]

//! Stdio proxy: spawns the real MCP server as a child, owns its stdio, and
//! runs every JSON-RPC frame (both directions) through a fail-closed
//! interceptor chain before forwarding. Deny synthesizes a JSON-RPC error
//! back to the agent; malformed frames are denied without crashing; an audit
//! write failure on a forward path fails closed; and a child crash synthesizes
//! errors for in-flight requests instead of hanging.

use std::collections::HashMap;

use blivast_audit::{AuditEntryInput, AuditSink};
use blivast_config::{Mode, ServerCfg};
use blivast_core::{Direction, Message, MsgContext, RpcError, Value};
use blivast_policy::{Decision, InterceptorChain};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

const MALFORMED_CODE: i64 = -32700; // JSON-RPC "parse error"
const AUDIT_FAIL_CODE: i64 = -32003; // audit write failed -> fail closed
const SERVER_DOWN_CODE: i64 = -32010; // MCP server terminated mid-request

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("failed to spawn server: {0}")]
    Spawn(String),
    #[error("server exited with status {0}")]
    ServerExited(String),
    #[error("io error: {0}")]
    Io(String),
}

pub struct Proxy {
    child: Child,
    chain: InterceptorChain,
    audit: Box<dyn AuditSink + Send>,
    server: String,
    mode: Mode,
}

impl Proxy {
    /// Spawn the configured MCP server with piped stdio. The child is killed
    /// if this `Proxy` is dropped, so a hung server is never leaked.
    pub fn spawn<S: AuditSink + Send + 'static>(
        cfg: &ServerCfg,
        chain: InterceptorChain,
        audit: S,
    ) -> Result<Proxy, ProxyError> {
        let (program, args) = cfg
            .cmd
            .split_first()
            .ok_or_else(|| ProxyError::Spawn("empty cmd".into()))?;
        let child = Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| ProxyError::Spawn(e.to_string()))?;
        Ok(Proxy {
            child,
            chain,
            audit: Box::new(audit),
            server: cfg.name.clone(),
            mode: cfg.policy.mode,
        })
    }

    /// Drive the proxy until the agent input closes or the server exits.
    /// A single task owns both directions, so either side terminating tears
    /// the session down deterministically (no hang).
    pub async fn run<R, W>(mut self, agent_in: R, mut agent_out: W) -> Result<(), ProxyError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let child_stdin = self.child.stdin.take();
        let child_stdout = self.child.stdout.take();
        let (mut child_stdin, child_stdout) = match (child_stdin, child_stdout) {
            (Some(i), Some(o)) => (i, o),
            _ => return Err(ProxyError::Io("child stdio not captured".into())),
        };

        let mut agent_lines = BufReader::new(agent_in).lines();
        let mut server_lines = BufReader::new(child_stdout).lines();
        let mut inflight: HashMap<String, Value> = HashMap::new();
        let mut child_died = false;

        loop {
            tokio::select! {
                agent = agent_lines.next_line() => {
                    let line = match agent {
                        Ok(Some(l)) => l,
                        _ => break, // agent closed input or read error
                    };
                    if line.trim().is_empty() { continue; }
                    match route(&self.chain, &mut *self.audit, &self.server,
                                Direction::AgentToServer, self.mode, &line).await {
                        Routed::Forward(l, id) => {
                            if let Some(id) = id { inflight.insert(id.to_string(), id); }
                            if write_line(&mut child_stdin, &l).await.is_err() {
                                child_died = true;
                                break;
                            }
                        }
                        Routed::ReplyToAgent(l) => { let _ = write_line(&mut agent_out, &l).await; }
                        Routed::Drop => {}
                    }
                }
                server = server_lines.next_line() => {
                    let line = match server {
                        Ok(Some(l)) => l,
                        _ => { child_died = true; break; } // server EOF/crash
                    };
                    if line.trim().is_empty() { continue; }
                    match route(&self.chain, &mut *self.audit, &self.server,
                                Direction::ServerToAgent, self.mode, &line).await {
                        Routed::Forward(l, id) => {
                            if let Some(id) = id { inflight.remove(&id.to_string()); }
                            let _ = write_line(&mut agent_out, &l).await;
                        }
                        Routed::ReplyToAgent(l) => { let _ = write_line(&mut agent_out, &l).await; }
                        Routed::Drop => {}
                    }
                }
            }
        }

        // Child crashed with requests outstanding: tell the agent instead of
        // leaving it waiting forever.
        if child_died {
            for (_, id) in inflight.drain() {
                let l = error_response(&id, SERVER_DOWN_CODE, "MCP server terminated mid-request");
                let _ = write_line(&mut agent_out, &l).await;
            }
        }

        match self.child.wait().await {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(ProxyError::ServerExited(status.to_string())),
            Err(e) => Err(ProxyError::Io(e.to_string())),
        }
    }
}

/// What to do with a message after inspection.
enum Routed {
    /// Send downstream (to child for agent->server, to agent for server->agent).
    /// The `Option<Value>` carries the message id for in-flight tracking.
    Forward(String, Option<Value>),
    /// Send a synthesized reply back to the agent.
    ReplyToAgent(String),
    /// Drop silently (e.g. a denied notification with no id).
    Drop,
}

async fn route(
    chain: &InterceptorChain,
    sink: &mut (dyn AuditSink + Send),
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
            // Fail-closed: never forward an unparseable frame.
            return Routed::ReplyToAgent(error_response(
                &Value::Null,
                MALFORMED_CODE,
                "malformed frame",
            ));
        }
    };

    let ctx = MsgContext::from(server, direction, &msg);
    let decision = chain.run(&ctx, &msg).await;

    match decision {
        Decision::Allow => forward_audited(
            sink,
            server,
            &ctx,
            direction,
            "Allow",
            None,
            msg.to_line(),
            ctx.request_id.clone(),
        ),
        Decision::Mutate(new) => {
            let id = ctx.request_id.clone();
            forward_audited(
                sink,
                server,
                &ctx,
                direction,
                "Mutate",
                None,
                new.to_line(),
                id,
            )
        }
        Decision::Deny { code, reason } => {
            if mode == Mode::Monitor {
                // Dry-run: record the would-block but forward anyway. Audit
                // failure here is non-fatal (monitor is explicitly permissive).
                let _ = audit(
                    sink,
                    server,
                    direction,
                    ctx.method.as_deref(),
                    ctx.tool.as_deref(),
                    "Monitor(would-deny)",
                    Some(&reason),
                );
                return Routed::Forward(msg.to_line(), ctx.request_id.clone());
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

/// Audit a forward decision; if the audit write fails under `enforce`, fail
/// closed (do not forward un-recorded traffic).
#[allow(clippy::too_many_arguments)]
fn forward_audited(
    sink: &mut (dyn AuditSink + Send),
    server: &str,
    ctx: &MsgContext,
    direction: Direction,
    decision: &str,
    reason: Option<&str>,
    payload: String,
    id: Option<Value>,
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
        Ok(()) => Routed::Forward(payload, id),
        Err(_) => {
            // Audit guarantee broken -> do not forward unrecorded.
            match (direction, id) {
                (_, Some(id)) => Routed::ReplyToAgent(error_response(
                    &id,
                    AUDIT_FAIL_CODE,
                    "blocked: audit write failed (fail-closed)",
                )),
                (_, None) => Routed::Drop,
            }
        }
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
    sink: &mut (dyn AuditSink + Send),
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
    sink.record(AuditEntryInput {
        ts: now_ts(),
        server: server.to_string(),
        direction: dir.to_string(),
        method: method.map(String::from),
        tool: tool.map(String::from),
        decision: decision.to_string(),
        reason: reason.map(String::from),
    })
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> std::io::Result<()> {
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\n").await?;
    w.flush().await
}

fn now_ts() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:09}", d.as_secs(), d.subsec_nanos())
}
