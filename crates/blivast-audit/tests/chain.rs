use std::io::{Read, Seek, SeekFrom, Write};

use blivast_audit::{verify, AuditEntryInput, FileAuditSink};

fn input(decision: &str, reason: &str) -> AuditEntryInput {
    AuditEntryInput {
        ts: "2026-11-08T00:00:00Z".into(),
        server: "fs".into(),
        direction: "AgentToServer".into(),
        method: Some("tools/call".into()),
        tool: Some("read_file".into()),
        decision: decision.into(),
        reason: Some(reason.into()),
    }
}

#[test]
fn chain_verifies_then_breaks_on_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.log");

    {
        let mut s = FileAuditSink::open(&p).unwrap();
        s.record(input("Deny", "blocked a")).unwrap();
        s.record(input("Allow", "ok b")).unwrap();
    }

    assert!(verify(&p).unwrap(), "fresh chain must verify");

    // Tamper: flip a byte in the middle of the file.
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&p)
        .unwrap();
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).unwrap();
    let idx = buf.iter().position(|&b| b == b'a').unwrap();
    buf[idx] = b'Z';
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&buf).unwrap();
    f.flush().unwrap();

    assert!(!verify(&p).unwrap(), "tampered chain must not verify");
}

#[test]
fn tail_truncation_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.log");
    {
        let mut s = FileAuditSink::open(&p).unwrap();
        s.record(input("Deny", "one")).unwrap();
        s.record(input("Allow", "two")).unwrap();
        s.record(input("Deny", "three")).unwrap();
    }
    assert!(verify(&p).unwrap(), "full chain must verify");

    // Delete the last record (the most incriminating one).
    let content = std::fs::read_to_string(&p).unwrap();
    let mut lines: Vec<&str> = content.lines().collect();
    lines.pop();
    std::fs::write(&p, format!("{}\n", lines.join("\n"))).unwrap();

    assert!(
        !verify(&p).unwrap(),
        "tail truncation must be detected via the sealed head anchor"
    );
}

#[test]
fn missing_log_is_not_valid() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("never_existed.log");
    assert!(
        verify(&p).is_err(),
        "verifying a missing log must fail closed, not report VALID"
    );
}

#[test]
fn first_entry_chains_from_zero() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("a.log");
    let mut s = FileAuditSink::open(&p).unwrap();
    s.record(input("Deny", "x")).unwrap();
    assert!(verify(&p).unwrap());
}
