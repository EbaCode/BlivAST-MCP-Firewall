use blivast_http::{parse_events, serialize, SseEvent};

#[test]
fn parses_single_data_event() {
    let (evs, rest) = parse_events("data: {\"x\":1}\n\n");
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].data, "{\"x\":1}");
    assert!(rest.is_empty());
}

#[test]
fn parses_event_with_type_and_id() {
    let (evs, _) = parse_events("event: message\nid: 7\ndata: hello\n\n");
    assert_eq!(evs[0].event.as_deref(), Some("message"));
    assert_eq!(evs[0].id.as_deref(), Some("7"));
    assert_eq!(evs[0].data, "hello");
}

#[test]
fn joins_multiline_data() {
    let (evs, _) = parse_events("data: line1\ndata: line2\n\n");
    assert_eq!(evs[0].data, "line1\nline2");
}

#[test]
fn buffers_partial_event() {
    let (evs, rest) = parse_events("data: {\"x\"");
    assert!(evs.is_empty());
    assert!(!rest.is_empty());
}

#[test]
fn roundtrips() {
    let ev = SseEvent {
        event: None,
        data: "{\"ok\":true}".into(),
        id: None,
    };
    let (evs, _) = parse_events(&serialize(&ev));
    assert_eq!(evs[0].data, ev.data);
}
