//! Minimal Server-Sent Events frame codec, enough to intercept the JSON-RPC
//! messages MCP carries over an SSE stream.

/// One SSE event. `data` holds the (possibly multi-line) payload with the
/// `data:` prefixes stripped and lines joined by `\n`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
}

/// Parse all complete events from `chunk`. Events are separated by a blank
/// line (`\n\n`). Returns the parsed events and any trailing partial text
/// that did not yet end in a blank line (feed it back with the next chunk).
pub fn parse_events(chunk: &str) -> (Vec<SseEvent>, String) {
    let mut events = Vec::new();
    // Normalize CRLF so the split is simple.
    let normalized = chunk.replace("\r\n", "\n");
    let mut rest = normalized.as_str();

    while let Some(idx) = rest.find("\n\n") {
        let block = &rest[..idx];
        if let Some(ev) = parse_block(block) {
            events.push(ev);
        }
        rest = &rest[idx + 2..];
    }
    (events, rest.to_string())
}

fn parse_block(block: &str) -> Option<SseEvent> {
    let mut event = None;
    let mut id = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for line in block.split('\n') {
        if line.is_empty() || line.starts_with(':') {
            continue; // blank or comment
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "data" => data_lines.push(value),
            "event" => event = Some(value.to_string()),
            "id" => id = Some(value.to_string()),
            _ => {}
        }
    }
    if data_lines.is_empty() && event.is_none() && id.is_none() {
        return None;
    }
    Some(SseEvent {
        event,
        data: data_lines.join("\n"),
        id,
    })
}

/// Serialize one event to SSE wire form (terminated by a blank line).
pub fn serialize(ev: &SseEvent) -> String {
    let mut out = String::new();
    if let Some(e) = &ev.event {
        out.push_str(&format!("event: {e}\n"));
    }
    if let Some(i) = &ev.id {
        out.push_str(&format!("id: {i}\n"));
    }
    for line in ev.data.split('\n') {
        out.push_str(&format!("data: {line}\n"));
    }
    out.push('\n');
    out
}
