#![forbid(unsafe_code)]

//! Append-only, hash-chained audit log for BlivAST.
//!
//! Each record stores the SHA-256 of the previous record (`prev_hash`) and
//! its own `hash` over the canonical serialization of its content fields.
//! Tampering with or deleting any record breaks the chain, which [`verify`]
//! detects.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit io error: {0}")]
    Io(String),
    #[error("audit serialization error: {0}")]
    Serde(String),
}

/// Caller-supplied audit content (everything except the chain hashes).
#[derive(Debug, Clone, Serialize)]
pub struct AuditEntryInput {
    pub ts: String,
    pub server: String,
    pub direction: String,
    pub method: Option<String>,
    pub tool: Option<String>,
    pub decision: String,
    pub reason: Option<String>,
}

/// The content fields hashed into the chain, in fixed declaration order so
/// serialization is deterministic.
#[derive(Debug, Serialize, Deserialize)]
struct HashInput {
    ts: String,
    server: String,
    direction: String,
    method: Option<String>,
    tool: Option<String>,
    decision: String,
    reason: Option<String>,
    prev_hash: String,
}

/// A full persisted audit record.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub server: String,
    pub direction: String,
    pub method: Option<String>,
    pub tool: Option<String>,
    pub decision: String,
    pub reason: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

impl AuditEntry {
    fn hash_input(&self) -> HashInput {
        HashInput {
            ts: self.ts.clone(),
            server: self.server.clone(),
            direction: self.direction.clone(),
            method: self.method.clone(),
            tool: self.tool.clone(),
            decision: self.decision.clone(),
            reason: self.reason.clone(),
            prev_hash: self.prev_hash.clone(),
        }
    }
}

/// Sink abstraction so later phases can fan out to SIEM.
pub trait AuditSink {
    fn record(&mut self, input: AuditEntryInput) -> Result<(), AuditError>;
}

impl AuditSink for Box<dyn AuditSink + Send> {
    fn record(&mut self, input: AuditEntryInput) -> Result<(), AuditError> {
        (**self).record(input)
    }
}

/// Fan-out sink: records to every inner sink. Fails closed — if any inner
/// sink errors, the tee errors (so a down SIEM/remote sink blocks traffic
/// under enforce rather than silently losing audit records).
pub struct TeeSink {
    sinks: Vec<Box<dyn AuditSink + Send>>,
}

impl TeeSink {
    pub fn new(sinks: Vec<Box<dyn AuditSink + Send>>) -> Self {
        Self { sinks }
    }
}

impl AuditSink for TeeSink {
    fn record(&mut self, input: AuditEntryInput) -> Result<(), AuditError> {
        let mut result = Ok(());
        for sink in &mut self.sinks {
            if let Err(e) = sink.record(input.clone()) {
                result = Err(e); // attempt all, surface a failure
            }
        }
        result
    }
}

/// Sealed head of the chain, stored beside the log as `<log>.head`. It pins
/// the record count and the latest hash so tail-truncation or last-record
/// edits (which leave the forward chain internally consistent) are detected.
#[derive(Debug, Serialize, Deserialize)]
struct Anchor {
    count: u64,
    hash: String,
}

fn anchor_path(path: &Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".head");
    std::path::PathBuf::from(s)
}

pub struct FileAuditSink {
    file: File,
    path: std::path::PathBuf,
    prev_hash: String,
    count: u64,
}

impl FileAuditSink {
    /// Open (creating if needed) an audit log, resuming the chain from the
    /// last record's hash if the file already has content.
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        let (prev_hash, count) = scan_tail(path)?;
        let prev_hash = prev_hash.unwrap_or_else(|| GENESIS.to_string());
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| AuditError::Io(e.to_string()))?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            prev_hash,
            count,
        })
    }

    fn write_anchor(&self) -> Result<(), AuditError> {
        let anchor = Anchor {
            count: self.count,
            hash: self.prev_hash.clone(),
        };
        let bytes = serde_json::to_vec(&anchor).map_err(|e| AuditError::Serde(e.to_string()))?;
        std::fs::write(anchor_path(&self.path), bytes).map_err(|e| AuditError::Io(e.to_string()))
    }

    /// Append one record, extending the hash chain.
    pub fn record(&mut self, input: AuditEntryInput) -> Result<(), AuditError> {
        let hi = HashInput {
            ts: input.ts.clone(),
            server: input.server.clone(),
            direction: input.direction.clone(),
            method: input.method.clone(),
            tool: input.tool.clone(),
            decision: input.decision.clone(),
            reason: input.reason.clone(),
            prev_hash: self.prev_hash.clone(),
        };
        let hash = hash_input(&hi)?;
        let entry = AuditEntry {
            ts: input.ts,
            server: input.server,
            direction: input.direction,
            method: input.method,
            tool: input.tool,
            decision: input.decision,
            reason: input.reason,
            prev_hash: self.prev_hash.clone(),
            hash: hash.clone(),
        };
        let line = serde_json::to_string(&entry).map_err(|e| AuditError::Serde(e.to_string()))?;
        writeln!(self.file, "{line}").map_err(|e| AuditError::Io(e.to_string()))?;
        self.file
            .flush()
            .map_err(|e| AuditError::Io(e.to_string()))?;
        self.prev_hash = hash;
        self.count += 1;
        self.write_anchor()?;
        Ok(())
    }
}

impl AuditSink for FileAuditSink {
    fn record(&mut self, input: AuditEntryInput) -> Result<(), AuditError> {
        FileAuditSink::record(self, input)
    }
}

/// Recompute the chain and report whether every link holds AND the sealed
/// head anchor (count + last hash) still matches. A missing log fails closed
/// (returns an error): a log that was deleted is not "valid".
pub fn verify(path: &Path) -> Result<bool, AuditError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(AuditError::Io(format!(
                "audit log not found: {}",
                path.display()
            )));
        }
        Err(e) => return Err(AuditError::Io(e.to_string())),
    };
    let reader = BufReader::new(file);
    let mut expected_prev = GENESIS.to_string();
    let mut count: u64 = 0;
    for line in reader.lines() {
        let line = line.map_err(|e| AuditError::Io(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry =
            serde_json::from_str(&line).map_err(|e| AuditError::Serde(e.to_string()))?;
        if entry.prev_hash != expected_prev {
            return Ok(false);
        }
        let recomputed = hash_input(&entry.hash_input())?;
        if recomputed != entry.hash {
            return Ok(false);
        }
        expected_prev = entry.hash;
        count += 1;
    }

    // Cross-check against the sealed anchor if present: catches tail
    // truncation and last-record substitution that the forward chain alone
    // cannot see.
    if let Some(anchor) = read_anchor(path)? {
        if anchor.count != count || anchor.hash != expected_prev {
            return Ok(false);
        }
    }
    Ok(true)
}

fn read_anchor(path: &Path) -> Result<Option<Anchor>, AuditError> {
    match std::fs::read(anchor_path(path)) {
        Ok(bytes) => {
            let a: Anchor =
                serde_json::from_slice(&bytes).map_err(|e| AuditError::Serde(e.to_string()))?;
            Ok(Some(a))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AuditError::Io(e.to_string())),
    }
}

/// Scan an existing log, returning (last hash, record count).
fn scan_tail(path: &Path) -> Result<(Option<String>, u64), AuditError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, 0)),
        Err(e) => return Err(AuditError::Io(e.to_string())),
    };
    let mut last = None;
    let mut count = 0;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| AuditError::Io(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry =
            serde_json::from_str(&line).map_err(|e| AuditError::Serde(e.to_string()))?;
        last = Some(entry.hash);
        count += 1;
    }
    Ok((last, count))
}

fn hash_input(input: &HashInput) -> Result<String, AuditError> {
    let bytes = serde_json::to_vec(input).map_err(|e| AuditError::Serde(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
