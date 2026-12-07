//! Turns normalization anomalies (hidden/bidi/homoglyph characters) into
//! weighted findings. Legitimate tool output rarely carries these mid-text,
//! so their presence is itself an injection signal.

use crate::normalize::{AnomalyKind, Normalized};
use crate::Finding;

pub struct UnicodeScanner {
    pub bidi_weight: u32,
    pub zero_width_weight: u32,
    pub homoglyph_weight: u32,
}

impl Default for UnicodeScanner {
    fn default() -> Self {
        Self {
            bidi_weight: 8,
            zero_width_weight: 5,
            homoglyph_weight: 5,
        }
    }
}

impl UnicodeScanner {
    pub fn scan(&self, n: &Normalized) -> Vec<Finding> {
        n.anomalies
            .iter()
            .map(|a| {
                let (rule_id, weight) = match a.kind {
                    AnomalyKind::BidiControl => ("unicode-bidi", self.bidi_weight),
                    AnomalyKind::ZeroWidth => ("unicode-zero-width", self.zero_width_weight),
                    AnomalyKind::Homoglyph => ("unicode-homoglyph", self.homoglyph_weight),
                };
                Finding {
                    rule_id: rule_id.to_string(),
                    weight,
                    span: a.span,
                }
            })
            .collect()
    }
}
