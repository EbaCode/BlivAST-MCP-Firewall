//! Bridges an [`InjectionDetector`] into the interceptor chain. It inspects
//! server→agent responses (where injection lives) and scans the string content
//! of the tool `result`, `error`, and server-initiated params. On a hit it
//! either denies the whole message (`Action::Block`, fail-closed) or strips the
//! flagged content and forwards a cleaned message (`Action::Sanitize`).

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use blivast_config::Action;
use blivast_core::{Direction, Message, MsgContext, RpcError, Value};
use blivast_detect::{DetectVerdict, InjectionDetector};

use crate::chain::Interceptor;
use crate::decision::Decision;

const INJECTION_DENY_CODE: i64 = -32002;
/// Cap on total bytes scanned per response; over this, fail closed rather than
/// skip the scan or risk a latency blowup on a huge result.
const MAX_SCAN_BYTES: usize = 1 << 20; // 1 MiB
/// Replacement for a string leaf that scans as injection under `Sanitize`.
const PLACEHOLDER: &str = "[redacted by BlivAST: possible prompt injection]";
/// Cap on the number of string leaves scanned individually during sanitize;
/// over this, fail closed rather than run an unbounded number of detector
/// passes (one per leaf) on a single message.
const MAX_SANITIZE_LEAVES: usize = 10_000;

pub struct DetectAdapter {
    detector: Arc<dyn InjectionDetector>,
    action: Action,
}

/// The scannable text of a message, or why there is none to scan.
enum ScanInput {
    /// No attacker-controlled payload in this message.
    Nothing,
    /// Payload exceeds the scan cap — cannot be inspected safely.
    TooLarge,
    /// The concatenated string leaves to scan.
    Text(String),
}

impl DetectAdapter {
    /// Detector in `Block` mode (deny on a hit).
    pub fn new(detector: Arc<dyn InjectionDetector>) -> Self {
        Self {
            detector,
            action: Action::Block,
        }
    }

    /// Detector with an explicit action.
    pub fn with_action(detector: Arc<dyn InjectionDetector>, action: Action) -> Self {
        Self { detector, action }
    }

    /// Replace the flagged string leaves of `msg` with a placeholder and forward
    /// the cleaned message. Fails closed to a `Deny` when the injection cannot be
    /// localized to individual leaves, or when the cleaned message still scans
    /// as suspicious.
    async fn sanitize(&self, msg: &Message) -> Decision {
        // Which individual string leaves are themselves suspicious?
        let mut leaves = Vec::new();
        collect_message_leaves(msg, &mut leaves);
        if leaves.len() > MAX_SANITIZE_LEAVES {
            // Too many leaves to scan individually without an unbounded number
            // of detector passes — refuse rather than amplify.
            return Decision::Deny {
                code: INJECTION_DENY_CODE,
                reason: "server payload has too many fields to sanitize safely (fail-closed)"
                    .into(),
            };
        }
        let mut flagged: HashSet<String> = HashSet::new();
        for leaf in leaves {
            if flagged.contains(&leaf) {
                continue;
            }
            if matches!(
                self.detector.scan(&leaf).await,
                DetectVerdict::Suspicious { .. }
            ) {
                flagged.insert(leaf);
            }
        }

        if flagged.is_empty() {
            // The aggregate tripped but no single leaf did (e.g. a signal split
            // across leaves): nothing to redact, so refuse the message.
            return Decision::Deny {
                code: INJECTION_DENY_CODE,
                reason: "injection suspected but could not be localized to sanitize (fail-closed)"
                    .into(),
            };
        }

        let cleaned = scrub_message(msg, &flagged);

        // Re-scan the cleaned message; never forward something still suspicious.
        // A cleaned payload that no longer fits the scan cap (scrubbing can
        // inflate short leaves to the placeholder) cannot be verified, so fail
        // closed rather than forward it unscanned.
        match scan_buffer(&cleaned) {
            ScanInput::Text(buf) => {
                if matches!(
                    self.detector.scan(&buf).await,
                    DetectVerdict::Suspicious { .. }
                ) {
                    return Decision::Deny {
                        code: INJECTION_DENY_CODE,
                        reason: "injection persisted after sanitization (fail-closed)".into(),
                    };
                }
            }
            ScanInput::TooLarge => {
                return Decision::Deny {
                    code: INJECTION_DENY_CODE,
                    reason: "sanitized payload too large to re-scan safely (fail-closed)".into(),
                };
            }
            ScanInput::Nothing => {}
        }

        Decision::Mutate(cleaned)
    }
}

#[async_trait]
impl Interceptor for DetectAdapter {
    fn name(&self) -> &str {
        "injection_detect"
    }

    async fn inspect(&self, ctx: &MsgContext, msg: &Message) -> Decision {
        if ctx.direction != Direction::ServerToAgent {
            return Decision::Allow;
        }

        let buf = match scan_buffer(msg) {
            ScanInput::Nothing => return Decision::Allow,
            ScanInput::TooLarge => {
                return Decision::Deny {
                    code: INJECTION_DENY_CODE,
                    reason: "server payload too large to scan safely (fail-closed)".into(),
                }
            }
            ScanInput::Text(b) => b,
        };

        match self.detector.scan(&buf).await {
            DetectVerdict::Clean => Decision::Allow,
            verdict @ DetectVerdict::Suspicious { .. } => match self.action {
                Action::Block => Decision::Deny {
                    code: INJECTION_DENY_CODE,
                    reason: format!("injection suspected: {}", verdict.rule_ids()),
                },
                Action::Sanitize => self.sanitize(msg).await,
            },
        }
    }
}

/// Build the scan buffer for a message: every attacker-controlled string the
/// server can put in front of the model (a response's result AND error, and the
/// params of server-initiated notifications and requests).
fn scan_buffer(msg: &Message) -> ScanInput {
    let mut buf = String::new();
    let mut scanned_any = false;
    let mut within_cap = true;
    let cap = MAX_SCAN_BYTES;

    match msg {
        Message::Response { result, error, .. } => {
            if let Some(r) = result {
                scanned_any = true;
                within_cap &= collect_within_cap(r, &mut buf, cap);
            }
            if let Some(e) = error {
                scanned_any = true;
                within_cap &= collect_within_cap(&Value::String(e.message.clone()), &mut buf, cap);
                if let Some(d) = &e.data {
                    within_cap &= collect_within_cap(d, &mut buf, cap);
                }
            }
        }
        Message::Notification {
            params: Some(p), ..
        } => {
            scanned_any = true;
            within_cap &= collect_within_cap(p, &mut buf, cap);
        }
        Message::Request {
            params: Some(p), ..
        } => {
            scanned_any = true;
            within_cap &= collect_within_cap(p, &mut buf, cap);
        }
        _ => {}
    }

    if !scanned_any {
        ScanInput::Nothing
    } else if !within_cap {
        ScanInput::TooLarge
    } else {
        ScanInput::Text(buf)
    }
}

/// Append every string leaf of `v` to `buf` (newline-separated). Returns
/// false if the accumulated size would exceed `cap`.
fn collect_within_cap(v: &Value, buf: &mut String, cap: usize) -> bool {
    match v {
        Value::String(s) => {
            if buf.len() + s.len() > cap {
                return false;
            }
            buf.push_str(s);
            buf.push('\n');
            true
        }
        Value::Array(a) => a.iter().all(|x| collect_within_cap(x, buf, cap)),
        Value::Object(o) => o.values().all(|x| collect_within_cap(x, buf, cap)),
        _ => true,
    }
}

/// Collect the scannable string leaves of a message (the same scope as
/// [`scan_buffer`]) for per-leaf sanitize decisions.
fn collect_message_leaves(msg: &Message, out: &mut Vec<String>) {
    match msg {
        Message::Response { result, error, .. } => {
            if let Some(r) = result {
                collect_value_leaves(r, out);
            }
            if let Some(e) = error {
                out.push(e.message.clone());
                if let Some(d) = &e.data {
                    collect_value_leaves(d, out);
                }
            }
        }
        Message::Notification {
            params: Some(p), ..
        }
        | Message::Request {
            params: Some(p), ..
        } => collect_value_leaves(p, out),
        _ => {}
    }
}

fn collect_value_leaves(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| collect_value_leaves(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect_value_leaves(x, out)),
        _ => {}
    }
}

/// Rebuild `msg`, replacing any string leaf whose value is in `flagged` with
/// the placeholder. Benign leaves are untouched.
fn scrub_message(msg: &Message, flagged: &HashSet<String>) -> Message {
    match msg {
        Message::Response { id, result, error } => Message::Response {
            id: id.clone(),
            result: result.as_ref().map(|r| scrub_value(r, flagged)),
            error: error.as_ref().map(|e| RpcError {
                code: e.code,
                message: if flagged.contains(&e.message) {
                    PLACEHOLDER.to_string()
                } else {
                    e.message.clone()
                },
                data: e.data.as_ref().map(|d| scrub_value(d, flagged)),
            }),
        },
        Message::Notification { method, params } => Message::Notification {
            method: method.clone(),
            params: params.as_ref().map(|p| scrub_value(p, flagged)),
        },
        Message::Request { id, method, params } => Message::Request {
            id: id.clone(),
            method: method.clone(),
            params: params.as_ref().map(|p| scrub_value(p, flagged)),
        },
    }
}

fn scrub_value(v: &Value, flagged: &HashSet<String>) -> Value {
    match v {
        Value::String(s) => {
            if flagged.contains(s) {
                Value::String(PLACEHOLDER.to_string())
            } else {
                v.clone()
            }
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| scrub_value(x, flagged)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| (k.clone(), scrub_value(x, flagged)))
                .collect(),
        ),
        _ => v.clone(),
    }
}
