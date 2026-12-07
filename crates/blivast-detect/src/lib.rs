#![forbid(unsafe_code)]

//! Prompt-injection detection seam for BlivAST.
//!
//! Phase 1 ships only the [`InjectionDetector`] trait and a [`NoopDetector`]
//! placeholder, so the proxy can wire the moat's extension point now. Phase 2
//! replaces the detector behind this stable interface.

mod corpus;
mod heuristic;
mod normalize;
mod signature;
mod structural;
mod unicode;

pub use corpus::{Corpus, CorpusError, Signature};
pub use heuristic::{HeuristicDetector, LayeredDetector};
pub use normalize::{normalize, Anomaly, AnomalyKind, Normalized};
pub use signature::SignatureScanner;
pub use structural::StructuralScanner;
pub use unicode::UnicodeScanner;

use async_trait::async_trait;

/// A single reason a payload was flagged, with the rule that fired, its
/// weight, and the matched span (byte offsets in the scanned text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub weight: u32,
    pub span: (usize, usize),
}

/// Verdict for a scanned text payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectVerdict {
    Clean,
    Suspicious { score: u32, findings: Vec<Finding> },
}

impl DetectVerdict {
    /// Comma-joined rule ids of the findings (empty for `Clean`). Used to
    /// build an explainable deny reason.
    pub fn rule_ids(&self) -> String {
        match self {
            DetectVerdict::Clean => String::new(),
            DetectVerdict::Suspicious { findings, .. } => findings
                .iter()
                .map(|f| f.rule_id.as_str())
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}

/// Scans text (e.g. a tool result) for prompt-injection indicators.
#[async_trait]
pub trait InjectionDetector: Send + Sync {
    async fn scan(&self, text: &str) -> DetectVerdict;
}

/// Phase-1 placeholder: treats everything as clean.
pub struct NoopDetector;

#[async_trait]
impl InjectionDetector for NoopDetector {
    async fn scan(&self, _text: &str) -> DetectVerdict {
        DetectVerdict::Clean
    }
}
