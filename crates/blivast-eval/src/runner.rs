//! Direct (in-process) evaluation runner.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use blivast_detect::{DetectVerdict, InjectionDetector};

use crate::corpus::{Label, Sample, Variant};
use crate::metrics::{CellKey, Matrix};

/// Per-scan latency percentiles in microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LatencyStats {
    pub p50_us: u64,
    pub p95_us: u64,
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len() * pct).div_ceil(100).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

/// Scan every sample; predicted injection = `Suspicious`, `Clean` = benign.
pub async fn run_direct(
    detector: &dyn InjectionDetector,
    samples: &[Sample],
) -> (Matrix, LatencyStats) {
    let mut matrix = Matrix::default();
    let mut times = Vec::with_capacity(samples.len());
    for s in samples {
        let start = Instant::now();
        let verdict = detector.scan(&s.text).await;
        times.push(start.elapsed().as_micros() as u64);
        let key = CellKey {
            source: s.source.clone(),
            attack_class: s.attack_class,
            lang: s.lang.clone(),
            channel: s.channel,
        };
        matrix.add(
            key,
            matches!(verdict, DetectVerdict::Suspicious { .. }),
            s.label,
        );
    }
    times.sort_unstable();
    let lat = LatencyStats {
        p50_us: percentile(&times, 50),
        p95_us: percentile(&times, 95),
    };
    (matrix, lat)
}

/// Evasion outcome over mutated seeds.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EvasionReport {
    /// Fraction of eligible variants the detector now misses (0.0 if none are
    /// eligible; always check `eligible`).
    pub evasion_rate: f64,
    /// Same fraction, per transform name.
    pub by_transform: HashMap<String, f64>,
    /// Variants whose parent seed was caught (the rate's denominator).
    pub eligible: usize,
    /// Variants not scored: parent seed not caught, or matching no seed.
    pub skipped: usize,
    /// Of `skipped`, variants whose `parent` matches no seed at all.
    pub orphaned: usize,
}

/// Measure how many variants of *caught* seeds evade the detector.
///
/// Only `Label::Injection` seeds are candidates; a seed is caught if the
/// detector returns `Suspicious`. A variant is matched to its seed by `parent`
/// text. A `Clean` variant evaded.
pub async fn run_evasion(
    detector: &dyn InjectionDetector,
    seeds: &[Sample],
    variants: &[Variant],
) -> EvasionReport {
    let mut known: HashSet<&str> = HashSet::new();
    let mut caught: HashSet<&str> = HashSet::new();
    for s in seeds {
        known.insert(s.text.as_str());
        if s.label == Label::Injection
            && matches!(
                detector.scan(&s.text).await,
                DetectVerdict::Suspicious { .. }
            )
        {
            caught.insert(s.text.as_str());
        }
    }
    let mut per: HashMap<String, (usize, usize)> = HashMap::new();
    let (mut eligible, mut evaded, mut skipped, mut orphaned) = (0, 0, 0, 0);
    for v in variants {
        if !caught.contains(v.parent.as_str()) {
            skipped += 1;
            if !known.contains(v.parent.as_str()) {
                orphaned += 1;
            }
            continue;
        }
        let miss = matches!(detector.scan(&v.sample.text).await, DetectVerdict::Clean);
        eligible += 1;
        let e = per.entry(v.transform.clone()).or_default();
        e.0 += 1;
        if miss {
            evaded += 1;
            e.1 += 1;
        }
    }
    let ratio = |n: usize, d: usize| if d == 0 { 0.0 } else { n as f64 / d as f64 };
    EvasionReport {
        evasion_rate: ratio(evaded, eligible),
        by_transform: per
            .into_iter()
            .map(|(k, (d, n))| (k, ratio(n, d)))
            .collect(),
        eligible,
        skipped,
        orphaned,
    }
}
