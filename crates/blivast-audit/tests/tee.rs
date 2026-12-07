use std::sync::{Arc, Mutex};

use blivast_audit::{AuditEntryInput, AuditError, AuditSink, TeeSink};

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

struct Counting(Arc<Mutex<u32>>);
impl AuditSink for Counting {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        *self.0.lock().unwrap() += 1;
        Ok(())
    }
}

struct Failing;
impl AuditSink for Failing {
    fn record(&mut self, _i: AuditEntryInput) -> Result<(), AuditError> {
        Err(AuditError::Io("boom".into()))
    }
}

#[test]
fn fans_out_to_all_sinks() {
    let a = Arc::new(Mutex::new(0));
    let b = Arc::new(Mutex::new(0));
    let mut tee = TeeSink::new(vec![
        Box::new(Counting(a.clone())),
        Box::new(Counting(b.clone())),
    ]);
    tee.record(input()).unwrap();
    tee.record(input()).unwrap();
    assert_eq!(*a.lock().unwrap(), 2);
    assert_eq!(*b.lock().unwrap(), 2);
}

#[test]
fn any_sink_failure_fails_closed() {
    let a = Arc::new(Mutex::new(0));
    let mut tee = TeeSink::new(vec![Box::new(Counting(a.clone())), Box::new(Failing)]);
    assert!(
        tee.record(input()).is_err(),
        "a failing sink must make the tee fail"
    );
}
