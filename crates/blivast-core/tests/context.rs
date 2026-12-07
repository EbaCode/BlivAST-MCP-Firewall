use blivast_core::{Direction, Message, MsgContext};

#[test]
fn extracts_tool_from_tools_call() {
    let m = Message::parse(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/x"}}}"#,
    )
    .unwrap();
    let ctx = MsgContext::from("fs", Direction::AgentToServer, &m);
    assert_eq!(ctx.tool.as_deref(), Some("read_file"));
    assert_eq!(ctx.method.as_deref(), Some("tools/call"));
    assert_eq!(ctx.server, "fs");
}

#[test]
fn no_tool_for_plain_method() {
    let m = Message::parse(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#).unwrap();
    let ctx = MsgContext::from("fs", Direction::AgentToServer, &m);
    assert_eq!(ctx.tool, None);
    assert_eq!(ctx.method.as_deref(), Some("ping"));
}

#[test]
fn response_has_no_method_or_tool() {
    let m = Message::parse(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#).unwrap();
    let ctx = MsgContext::from("fs", Direction::ServerToAgent, &m);
    assert_eq!(ctx.method, None);
    assert_eq!(ctx.tool, None);
}
