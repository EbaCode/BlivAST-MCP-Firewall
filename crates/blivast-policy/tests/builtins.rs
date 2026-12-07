use blivast_core::{Direction, Message, MsgContext};
use blivast_policy::{Decision, DenyPaths, Interceptor, ScopeTools};

fn tool_msg(tool: &str, path: Option<&str>) -> Message {
    let args = match path {
        Some(p) => format!(r#","arguments":{{"path":"{}"}}"#, p.replace('\\', "\\\\")),
        None => String::new(),
    };
    Message::parse(&format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}"{args}}}}}"#
    ))
    .unwrap()
}
fn ctx(m: &Message) -> MsgContext {
    MsgContext::from("fs", Direction::AgentToServer, m)
}

#[tokio::test]
async fn scope_allows_listed_tool() {
    let s = ScopeTools::new(Some(vec!["read_file".into()]));
    let m = tool_msg("read_file", None);
    assert_eq!(s.inspect(&ctx(&m), &m).await, Decision::Allow);
}

#[tokio::test]
async fn scope_denies_unlisted_tool() {
    let s = ScopeTools::new(Some(vec!["read_file".into()]));
    let m = tool_msg("delete_file", None);
    assert!(matches!(
        s.inspect(&ctx(&m), &m).await,
        Decision::Deny { .. }
    ));
}

#[tokio::test]
async fn scope_none_denies_all_calls() {
    let s = ScopeTools::new(None);
    let m = tool_msg("read_file", None);
    assert!(matches!(
        s.inspect(&ctx(&m), &m).await,
        Decision::Deny { .. }
    ));
}

#[tokio::test]
async fn scope_ignores_non_tool_messages() {
    let s = ScopeTools::new(None);
    let m = Message::parse(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
    assert_eq!(s.inspect(&ctx(&m), &m).await, Decision::Allow);
}

#[tokio::test]
async fn denypaths_blocks_etc_and_env() {
    let d = DenyPaths::new(&["/etc/**".into(), "**/.env".into()]).unwrap();
    for p in ["/etc/passwd", "/app/.env"] {
        let m = tool_msg("read_file", Some(p));
        assert!(
            matches!(d.inspect(&ctx(&m), &m).await, Decision::Deny { .. }),
            "{p} should be denied"
        );
    }
}

#[tokio::test]
async fn denypaths_blocks_traversal() {
    let d = DenyPaths::new(&["/etc/**".into()]).unwrap();
    let m = tool_msg("read_file", Some("/data/../etc/passwd"));
    assert!(matches!(
        d.inspect(&ctx(&m), &m).await,
        Decision::Deny { .. }
    ));
}

#[tokio::test]
async fn denypaths_allows_safe_path() {
    let d = DenyPaths::new(&["/etc/**".into()]).unwrap();
    let m = tool_msg("read_file", Some("/data/report.txt"));
    assert_eq!(d.inspect(&ctx(&m), &m).await, Decision::Allow);
}

// --- Fix A: DenyPaths bypass family (review finding #1 Critical, #6 Minor) ---

fn tool_msg_raw(params_json: &str) -> Message {
    Message::parse(&format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{params_json}}}"#
    ))
    .unwrap()
}

#[tokio::test]
async fn denypaths_blocks_backslash_separators() {
    let d = DenyPaths::new(&["**/.env".into(), "**/secrets/**".into()]).unwrap();
    for p in [r"C:\Users\app\.env", r"data\..\secrets\key"] {
        let m = tool_msg("read_file", Some(p));
        assert!(
            matches!(d.inspect(&ctx(&m), &m).await, Decision::Deny { .. }),
            "backslash path {p} should be denied"
        );
    }
}

#[tokio::test]
async fn denypaths_is_case_insensitive() {
    let d = DenyPaths::new(&["**/.env".into()]).unwrap();
    let m = tool_msg("read_file", Some("/app/.ENV"));
    assert!(matches!(
        d.inspect(&ctx(&m), &m).await,
        Decision::Deny { .. }
    ));
}

#[tokio::test]
async fn denypaths_inspects_all_argument_leaves() {
    // read_multiple_files uses `paths: [...]`, not `path`.
    let d = DenyPaths::new(&["/etc/**".into()]).unwrap();
    let m = tool_msg_raw(
        r#"{"name":"read_multiple_files","arguments":{"paths":["/data/ok.txt","/etc/passwd"]}}"#,
    );
    assert!(
        matches!(d.inspect(&ctx(&m), &m).await, Decision::Deny { .. }),
        "a denied path inside an array argument must be blocked"
    );
}

#[tokio::test]
async fn denypaths_inspects_alternate_key() {
    // move_file uses `source`/`destination`.
    let d = DenyPaths::new(&["**/.env".into()]).unwrap();
    let m = tool_msg_raw(
        r#"{"name":"move_file","arguments":{"source":"/app/.env","destination":"/tmp/x"}}"#,
    );
    assert!(matches!(
        d.inspect(&ctx(&m), &m).await,
        Decision::Deny { .. }
    ));
}

// --- Fix B: ambiguous tools/call fails closed (review finding #5) ---

#[tokio::test]
async fn scope_denies_tools_call_without_name() {
    let s = ScopeTools::new(Some(vec!["read_file".into()]));
    // tools/call but no `name` -> ctx.tool is None, but it IS a tool call.
    let m = tool_msg_raw(r#"{"arguments":{"path":"/etc/passwd"}}"#);
    assert!(
        matches!(s.inspect(&ctx(&m), &m).await, Decision::Deny { .. }),
        "an unclassifiable tools/call must be denied"
    );
}
