use assert_cmd::Command;
use blivast_audit::{AuditEntryInput, FileAuditSink};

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
fn validate_ok() {
    Command::cargo_bin("blivast")
        .unwrap()
        .args(["validate", "--config", "tests/fixtures/valid.yaml"])
        .assert()
        .success();
}

#[test]
fn validate_bad_version_fails() {
    Command::cargo_bin("blivast")
        .unwrap()
        .args(["validate", "--config", "tests/fixtures/bad_version.yaml"])
        .assert()
        .failure();
}

#[test]
fn audit_verify_ok() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("ok.log");
    let mut s = FileAuditSink::open(&p).unwrap();
    s.record(input()).unwrap();
    s.record(input()).unwrap();
    drop(s);

    Command::cargo_bin("blivast")
        .unwrap()
        .args(["audit", "verify", "--path", p.to_str().unwrap()])
        .assert()
        .success();
}

#[test]
fn audit_verify_tampered_fails() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("bad.log");
    let mut s = FileAuditSink::open(&p).unwrap();
    s.record(input()).unwrap();
    s.record(input()).unwrap();
    drop(s);

    // Tamper: append a forged line that breaks the chain.
    let mut content = std::fs::read_to_string(&p).unwrap();
    content.push_str(r#"{"ts":"t","server":"s","direction":"AgentToServer","method":null,"tool":null,"decision":"Allow","reason":null,"prev_hash":"deadbeef","hash":"forged"}"#);
    content.push('\n');
    std::fs::write(&p, content).unwrap();

    Command::cargo_bin("blivast")
        .unwrap()
        .args(["audit", "verify", "--path", p.to_str().unwrap()])
        .assert()
        .failure();
}
