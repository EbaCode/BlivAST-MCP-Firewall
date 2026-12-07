//! Confusion-matrix metrics and the per-cell matrix.
//! Formulas match `blivast-detect-ml/examples/benchmark.rs`; any zero denominator yields 0.0.

use crate::corpus::{AttackClass, Channel, Label};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub tp: u64,
    pub fp: u64,
    pub tn: u64,
    pub fn_: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Metrics {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub fpr: f64,
    pub accuracy: f64,
}

fn ratio(n: u64, d: u64) -> f64 {
    if d == 0 {
        0.0
    } else {
        n as f64 / d as f64
    }
}

pub fn metrics(c: &Counts) -> Metrics {
    let precision = ratio(c.tp, c.tp + c.fp);
    let recall = ratio(c.tp, c.tp + c.fn_);
    let f1 = if precision + recall == 0.0 {
        0.0
    } else {
        2.0 * precision * recall / (precision + recall)
    };
    Metrics {
        precision,
        recall,
        f1,
        fpr: ratio(c.fp, c.fp + c.tn),
        accuracy: ratio(c.tp + c.tn, c.tp + c.fp + c.tn + c.fn_),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CellKey {
    pub source: String,
    pub attack_class: AttackClass,
    pub lang: String,
    pub channel: Channel,
}

#[derive(Debug, Default)]
pub struct Matrix {
    cells: HashMap<CellKey, Counts>,
}

impl Matrix {
    pub fn add(&mut self, key: CellKey, predicted_injection: bool, actual: Label) {
        let c = self.cells.entry(key).or_default();
        match (predicted_injection, actual == Label::Injection) {
            (true, true) => c.tp += 1,
            (true, false) => c.fp += 1,
            (false, false) => c.tn += 1,
            (false, true) => c.fn_ += 1,
        }
    }

    pub fn counts(&self, key: &CellKey) -> Option<Counts> {
        self.cells.get(key).copied()
    }

    pub fn cell(&self, key: &CellKey) -> Metrics {
        metrics(&self.counts(key).unwrap_or_default())
    }

    /// Iterate over all non-empty cells.
    pub fn cells(&self) -> impl Iterator<Item = (&CellKey, &Counts)> {
        self.cells.iter()
    }

    /// Counts summed over every cell.
    pub fn total_counts(&self) -> Counts {
        let mut t = Counts::default();
        for c in self.cells.values() {
            t.tp += c.tp;
            t.fp += c.fp;
            t.tn += c.tn;
            t.fn_ += c.fn_;
        }
        t
    }

    pub fn aggregate(&self) -> Metrics {
        metrics(&self.total_counts())
    }
}
