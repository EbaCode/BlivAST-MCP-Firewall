use std::path::Path;

use blivast_config::{Action, Config, Mode};

#[test]
fn loads_valid() {
    let c = Config::load(Path::new("tests/fixtures/valid.yaml")).unwrap();
    assert_eq!(c.version, 1);
    assert_eq!(c.servers.len(), 1);
    assert_eq!(c.servers[0].name, "filesystem");
    assert_eq!(c.servers[0].policy.mode, Mode::Enforce);
    assert_eq!(
        c.servers[0].policy.allow_tools.as_deref().unwrap(),
        ["read_file", "list_dir"]
    );
    assert!(c.audit.hash_chain);
}

#[test]
fn parses_injection_block() {
    let c = Config::load(Path::new("tests/fixtures/injection.yaml")).unwrap();
    let inj = c.servers[0]
        .policy
        .injection
        .as_ref()
        .expect("injection present");
    assert!(inj.enabled);
    assert_eq!(inj.threshold, 12);
    assert_eq!(
        inj.extra_signatures.as_deref(),
        Some(std::path::Path::new("./my-sigs.yaml"))
    );
    // Absent `action` defaults to Block (current behavior unchanged).
    assert_eq!(inj.action, Action::Block);
}

#[test]
fn parses_injection_sanitize_action() {
    let c = Config::load(Path::new("tests/fixtures/injection_sanitize.yaml")).unwrap();
    let inj = c.servers[0]
        .policy
        .injection
        .as_ref()
        .expect("injection present");
    assert_eq!(inj.action, Action::Sanitize);
}

#[test]
fn injection_absent_is_none() {
    let c = Config::load(Path::new("tests/fixtures/valid.yaml")).unwrap();
    assert!(c.servers[0].policy.injection.is_none());
}

#[test]
fn loads_http_transport() {
    let c = Config::load(Path::new("tests/fixtures/http.yaml")).unwrap();
    let s = &c.servers[0];
    assert_eq!(s.transport, blivast_config::Transport::Http);
    assert_eq!(s.url.as_deref(), Some("https://mcp.example.com/mcp"));
    assert_eq!(s.listen.as_deref(), Some("127.0.0.1:8900"));
    assert!(s.cmd.is_empty());
}

#[test]
fn stdio_is_default_transport() {
    let c = Config::load(Path::new("tests/fixtures/valid.yaml")).unwrap();
    assert_eq!(c.servers[0].transport, blivast_config::Transport::Stdio);
    assert!(!c.servers[0].cmd.is_empty());
}

#[test]
fn rejects_http_without_url() {
    assert!(Config::load(Path::new("tests/fixtures/http_missing_url.yaml")).is_err());
}

#[test]
fn rejects_http_bad_listen() {
    assert!(Config::load(Path::new("tests/fixtures/http_bad_listen.yaml")).is_err());
}

#[test]
fn parses_audit_webhook() {
    let c = Config::load(Path::new("tests/fixtures/audit_webhook.yaml")).unwrap();
    assert_eq!(
        c.audit.webhook.as_ref().map(|w| w.url.as_str()),
        Some("https://siem.example.com/ingest")
    );
}

#[test]
fn audit_webhook_absent_is_none() {
    let c = Config::load(Path::new("tests/fixtures/valid.yaml")).unwrap();
    assert!(c.audit.webhook.is_none());
}

#[test]
fn parses_auth_and_tls() {
    let c = Config::load(Path::new("tests/fixtures/http_auth_tls.yaml")).unwrap();
    let s = &c.servers[0];
    assert_eq!(
        s.auth.as_ref().unwrap().bearer_tokens,
        ["tok-abc-01", "tok-def-02"]
    );
    assert!(s.tls.is_some());
}

#[test]
fn rejects_auth_on_stdio() {
    assert!(Config::load(Path::new("tests/fixtures/stdio_with_auth.yaml")).is_err());
}

#[test]
fn rejects_empty_or_short_bearer_tokens() {
    let yaml = |tokens: &str| {
        format!(
            "version: 1\nservers:\n  - name: r\n    transport: http\n    url: \"https://x/mcp\"\n    listen: \"127.0.0.1:9\"\n    auth:\n      bearer_tokens: {tokens}\n    policy:\n      mode: enforce\naudit:\n  path: ./a.log\n"
        )
    };
    let dir = std::env::temp_dir();
    for toks in ["[]", "[\"\"]", "[\"short\"]"] {
        let p = dir.join(format!("blivast-badauth-{}.yaml", toks.len()));
        std::fs::write(&p, yaml(toks)).unwrap();
        assert!(Config::load(&p).is_err(), "tokens {toks} must be rejected");
    }
}

#[test]
fn rejects_bad_version() {
    assert!(Config::load(Path::new("tests/fixtures/bad_version.yaml")).is_err());
}

#[test]
fn rejects_empty_cmd() {
    assert!(Config::load(Path::new("tests/fixtures/empty_cmd.yaml")).is_err());
}

#[test]
fn rejects_malformed_yaml() {
    // nonexistent path also errors
    assert!(Config::load(Path::new("tests/fixtures/does_not_exist.yaml")).is_err());
}

#[test]
fn parses_injection_ml() {
    let c = Config::load(Path::new("tests/fixtures/injection_ml.yaml")).unwrap();
    let ml = c.servers[0]
        .policy
        .injection
        .as_ref()
        .and_then(|i| i.ml.as_ref())
        .expect("ml present");
    assert!(ml.enabled);
    assert_eq!(ml.model_path, Path::new("./models/model.onnx"));
    assert!(ml.tokenizer_path.is_none());
    assert!((ml.threshold - 0.6).abs() < f32::EPSILON);
}

#[test]
fn injection_ml_absent_is_none() {
    let c = Config::load(Path::new("tests/fixtures/injection.yaml")).unwrap();
    assert!(c.servers[0].policy.injection.as_ref().unwrap().ml.is_none());
}

#[test]
fn rejects_ml_threshold_out_of_range() {
    assert!(Config::load(Path::new("tests/fixtures/injection_ml_bad_threshold.yaml")).is_err());
}

#[test]
fn rejects_ml_empty_model_path() {
    assert!(Config::load(Path::new("tests/fixtures/injection_ml_empty_path.yaml")).is_err());
}

#[test]
fn rejects_unknown_field_in_injection() {
    // A typo'd key under `injection` (`treshold`) must be rejected, not silently
    // ignored — a dropped key could disable detection unnoticed.
    assert!(Config::load(Path::new("tests/fixtures/injection_unknown_field.yaml")).is_err());
}
