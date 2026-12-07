use blivast_core::Message;

/// Outcome of an interceptor inspecting a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Let the message proceed unchanged.
    Allow,
    /// Block the message; `code`/`reason` surface as a JSON-RPC error.
    Deny { code: i64, reason: String },
    /// Replace the message with a modified one (e.g. redaction).
    Mutate(Message),
}
