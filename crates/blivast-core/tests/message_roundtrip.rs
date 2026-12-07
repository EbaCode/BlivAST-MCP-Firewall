use blivast_core::Message;

#[test]
fn parses_request() {
    let m = Message::parse(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}"#,
    )
    .unwrap();
    assert!(matches!(m, Message::Request { ref method, .. } if method == "tools/call"));
}

#[test]
fn parses_response() {
    let m = Message::parse(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#).unwrap();
    assert!(matches!(m, Message::Response { .. }));
}

#[test]
fn parses_notification() {
    let m = Message::parse(r#"{"jsonrpc":"2.0","method":"notify/x","params":null}"#).unwrap();
    assert!(matches!(m, Message::Notification { ref method, .. } if method == "notify/x"));
}

#[test]
fn rejects_non_json() {
    assert!(Message::parse("not json").is_err());
}

#[test]
fn request_roundtrips() {
    let line = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":null}"#;
    let m = Message::parse(line).unwrap();
    assert_eq!(Message::parse(&m.to_line()).unwrap(), m);
}
