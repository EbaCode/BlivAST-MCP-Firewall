#![forbid(unsafe_code)]

//! Remote audit sink: forwards each audit record to an HTTP endpoint (a SIEM /
//! webhook) off the request path. A bounded channel decouples `record` (which
//! must stay non-blocking) from the async HTTP delivery; when the channel is
//! full the record fails **closed** (back-pressure blocks traffic under
//! enforce rather than silently dropping audit).

use blivast_audit::{AuditEntryInput, AuditError, AuditSink};
use tokio::sync::mpsc;

const DEFAULT_CAPACITY: usize = 1024;

pub struct WebhookSink {
    tx: mpsc::Sender<AuditEntryInput>,
}

impl WebhookSink {
    /// Build a sink posting to `url`. Must be called from within a Tokio
    /// runtime (the proxy/gateway always run under `#[tokio::main]`).
    pub fn new(url: &str) -> WebhookSink {
        Self::with_capacity(url, DEFAULT_CAPACITY)
    }

    pub fn with_capacity(url: &str, capacity: usize) -> WebhookSink {
        let (tx, mut rx) = mpsc::channel::<AuditEntryInput>(capacity);
        let client = reqwest::Client::new();
        let url = url.to_string();
        tokio::spawn(async move {
            while let Some(entry) = rx.recv().await {
                // Best-effort delivery; the local hash-chained sink remains the
                // durable record, this is the off-host forensic copy.
                let _ = client.post(&url).json(&entry).send().await;
            }
        });
        WebhookSink { tx }
    }
}

impl AuditSink for WebhookSink {
    fn record(&mut self, input: AuditEntryInput) -> Result<(), AuditError> {
        classify(self.tx.try_send(input))
    }
}

/// Map a channel send outcome to a fail-closed audit result.
fn classify(r: Result<(), mpsc::error::TrySendError<AuditEntryInput>>) -> Result<(), AuditError> {
    match r {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => Err(AuditError::Io(
            "audit webhook back-pressure: SIEM not keeping up (fail-closed)".into(),
        )),
        Err(mpsc::error::TrySendError::Closed(_)) => {
            Err(AuditError::Io("audit webhook channel closed".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> AuditEntryInput {
        AuditEntryInput {
            ts: "t".into(),
            server: "s".into(),
            direction: "AgentToServer".into(),
            method: None,
            tool: None,
            decision: "Allow".into(),
            reason: None,
        }
    }

    #[test]
    fn classify_full_is_error() {
        let (tx, _rx) = mpsc::channel::<AuditEntryInput>(1);
        tx.try_send(input()).unwrap(); // fill
        let e = tx.try_send(input()).unwrap_err(); // now full
        assert!(classify(Err(e)).is_err(), "full channel must fail closed");
    }

    #[test]
    fn classify_closed_is_error() {
        let (tx, rx) = mpsc::channel::<AuditEntryInput>(1);
        drop(rx);
        let e = tx.try_send(input()).unwrap_err();
        assert!(classify(Err(e)).is_err(), "closed channel must fail closed");
    }

    #[test]
    fn classify_ok() {
        assert!(classify(Ok(())).is_ok());
    }
}
