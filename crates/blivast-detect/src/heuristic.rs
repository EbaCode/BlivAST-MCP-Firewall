//! The heuristic detector composes the signature, unicode, and structural
//! scanners over a single normalization pass, sums weighted findings, and
//! flags when the score meets the configured threshold. `LayeredDetector`
//! chains detectors so an ML layer (F2.5) can slot in behind the same trait.

use async_trait::async_trait;

use crate::corpus::Corpus;
use crate::normalize::normalize;
use crate::signature::SignatureScanner;
use crate::structural::StructuralScanner;
use crate::unicode::UnicodeScanner;
use crate::{DetectVerdict, Finding, InjectionDetector};

/// Drop findings whose span is fully contained in another finding's span,
/// keeping the higher-weight (and, on a tie, wider) match. Overlapping matches
/// over the same text region describe one indicator and must not stack; purely
/// partial overlaps of distinct phrases are corroborating and are kept.
///
/// Only sound for findings sharing a coordinate system — here the signature and
/// structural scanners, both over normalized text. Unicode findings carry raw
/// offsets and are summed separately.
fn dedup_contained(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then((b.span.1 - b.span.0).cmp(&(a.span.1 - a.span.0)))
    });
    let mut kept: Vec<Finding> = Vec::with_capacity(findings.len());
    for f in findings {
        let contained = kept
            .iter()
            .any(|k| k.span.0 <= f.span.0 && f.span.1 <= k.span.1);
        if !contained {
            kept.push(f);
        }
    }
    kept
}

pub struct HeuristicDetector {
    threshold: u32,
    signature: SignatureScanner,
    unicode: UnicodeScanner,
    structural: StructuralScanner,
}

impl HeuristicDetector {
    pub fn new(corpus: &Corpus, threshold: u32) -> Self {
        Self {
            threshold,
            signature: SignatureScanner::build(corpus),
            unicode: UnicodeScanner::default(),
            structural: StructuralScanner::new(),
        }
    }
}

#[async_trait]
impl InjectionDetector for HeuristicDetector {
    async fn scan(&self, text: &str) -> DetectVerdict {
        let n = normalize(text);
        // Signature + structural share normalized-text coordinates, so collapse
        // contained matches before scoring. Unicode findings use raw offsets and
        // are independent evidence, added after the dedup.
        let mut findings = self.signature.scan(&n);
        findings.extend(self.structural.scan(&n));
        let mut findings = dedup_contained(findings);
        findings.extend(self.unicode.scan(&n));

        let score: u32 = findings.iter().map(|f| f.weight).sum();
        if score >= self.threshold {
            DetectVerdict::Suspicious { score, findings }
        } else {
            DetectVerdict::Clean
        }
    }
}

/// Ordered list of detectors; the first `Suspicious` wins. Seam for the
/// F2.5 ML classifier.
pub struct LayeredDetector {
    layers: Vec<Box<dyn InjectionDetector>>,
}

impl LayeredDetector {
    pub fn new(layers: Vec<Box<dyn InjectionDetector>>) -> Self {
        Self { layers }
    }
}

#[async_trait]
impl InjectionDetector for LayeredDetector {
    async fn scan(&self, text: &str) -> DetectVerdict {
        for layer in &self.layers {
            let v = layer.scan(text).await;
            if matches!(v, DetectVerdict::Suspicious { .. }) {
                return v;
            }
        }
        DetectVerdict::Clean
    }
}
