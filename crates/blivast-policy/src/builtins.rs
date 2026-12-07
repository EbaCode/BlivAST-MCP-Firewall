use async_trait::async_trait;
use blivast_core::{Message, MsgContext, Value};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::chain::Interceptor;
use crate::decision::Decision;

/// Deny code for policy blocks (JSON-RPC application error range).
const POLICY_DENY_CODE: i64 = -32001;

/// Enforce a tool allowlist. Only applies to `tools/call`. An allowlist of
/// `None` denies every tool call (secure default).
pub struct ScopeTools {
    allow: Option<Vec<String>>,
}

impl ScopeTools {
    pub fn new(allow: Option<Vec<String>>) -> Self {
        Self { allow }
    }
}

#[async_trait]
impl Interceptor for ScopeTools {
    fn name(&self) -> &str {
        "scope_tools"
    }

    async fn inspect(&self, ctx: &MsgContext, _msg: &Message) -> Decision {
        let Some(tool) = &ctx.tool else {
            // A tools/call we cannot classify (missing/invalid `name`) is
            // ambiguous: fail closed rather than let it through.
            if ctx.method.as_deref() == Some("tools/call") {
                return Decision::Deny {
                    code: POLICY_DENY_CODE,
                    reason: "unclassifiable tools/call (missing tool name) denied".into(),
                };
            }
            // Other (non-tool) messages are out of scope for this interceptor.
            return Decision::Allow;
        };
        match &self.allow {
            None => Decision::Deny {
                code: POLICY_DENY_CODE,
                reason: format!("tool '{tool}' denied: no tools allowed under enforce"),
            },
            Some(list) if list.iter().any(|t| t == tool) => Decision::Allow,
            Some(_) => Decision::Deny {
                code: POLICY_DENY_CODE,
                reason: format!("tool '{tool}' not in allow_tools"),
            },
        }
    }
}

/// Deny tool calls that reference a denied path in any string argument.
///
/// Every string leaf under `arguments` (nested objects and arrays included)
/// is treated as a candidate path — not just `arguments.path` — because MCP
/// tools use many path keys (`paths`, `source`, `destination`, ...). Each
/// candidate is normalized (backslashes folded to `/`, `.`/`..` resolved)
/// before matching, and globs are case-insensitive, so separator, traversal,
/// and case tricks cannot slip a denied path past the rule.
pub struct DenyPaths {
    globs: GlobSet,
}

impl DenyPaths {
    pub fn new(patterns: &[String]) -> Result<Self, globset::Error> {
        let mut builder = GlobSetBuilder::new();
        for p in patterns {
            builder.add(
                GlobBuilder::new(p)
                    .case_insensitive(true)
                    .literal_separator(false)
                    .build()?,
            );
        }
        Ok(Self {
            globs: builder.build()?,
        })
    }

    fn is_denied(&self, raw: &str) -> bool {
        let normalized = normalize_path(raw);
        if self.globs.is_match(&normalized) {
            return true;
        }
        // Also test an absolute form of a relative candidate, so an absolute
        // rule like `/etc/**` still catches `etc/passwd`.
        if !normalized.starts_with('/') {
            return self.globs.is_match(format!("/{normalized}"));
        }
        false
    }
}

#[async_trait]
impl Interceptor for DenyPaths {
    fn name(&self) -> &str {
        "deny_paths"
    }

    async fn inspect(&self, ctx: &MsgContext, msg: &Message) -> Decision {
        if ctx.tool.is_none() {
            return Decision::Allow;
        }
        let mut candidates = Vec::new();
        if let Some(args) = arguments_of(msg) {
            collect_strings(args, &mut candidates);
        }
        for c in &candidates {
            if self.is_denied(c) {
                let normalized = normalize_path(c);
                return Decision::Deny {
                    code: POLICY_DENY_CODE,
                    reason: format!("path '{normalized}' matches a deny_paths rule"),
                };
            }
        }
        Decision::Allow
    }
}

fn arguments_of(msg: &Message) -> Option<&Value> {
    let params = match msg {
        Message::Request { params, .. } => params.as_ref()?,
        Message::Notification { params, .. } => params.as_ref()?,
        Message::Response { .. } => return None,
    };
    params.get("arguments")
}

/// Collect every string leaf in a JSON value (recursing objects and arrays).
fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect_strings(x, out)),
        _ => {}
    }
}

/// Lexically clean a path: fold `\` to `/`, then resolve `.` and `..`
/// segments without touching the filesystem. Preserves a leading `/`.
fn normalize_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    let absolute = path.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(out.last(), Some(&s) if s != "..") {
                    out.pop();
                } else if !absolute {
                    out.push("..");
                }
            }
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}
