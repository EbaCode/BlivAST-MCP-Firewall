//! Signature scanner over normalized text. Each corpus phrase compiles to a
//! whitespace-insensitive regex (optional whitespace between every character),
//! so letter-spacing and inserted-space evasions ("ig nore", "i g n o r e")
//! still match. A pattern that fails to compile is skipped, never panicked on,
//! so a user-supplied corpus cannot crash startup.

use regex::Regex;

use crate::corpus::Corpus;
use crate::normalize::Normalized;
use crate::Finding;

struct Rule {
    id: String,
    weight: u32,
    re: Regex,
}

pub struct SignatureScanner {
    rules: Vec<Rule>,
}

impl SignatureScanner {
    pub fn build(corpus: &Corpus) -> SignatureScanner {
        let rules = corpus
            .signatures
            .iter()
            .filter_map(|s| {
                Regex::new(&whitespace_insensitive(&s.pattern))
                    .ok()
                    .map(|re| Rule {
                        id: s.id.clone(),
                        weight: s.weight,
                        re,
                    })
            })
            .collect();
        SignatureScanner { rules }
    }

    pub fn scan(&self, n: &Normalized) -> Vec<Finding> {
        let mut findings = Vec::new();
        for rule in &self.rules {
            if let Some(m) = rule.re.find(&n.text) {
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    weight: rule.weight,
                    span: (m.start(), m.end()),
                });
            }
        }
        findings
    }
}

/// Build a regex that matches `pattern` tolerant of inserted whitespace:
/// `\s*` between adjacent characters, `\s+` where the pattern has a space.
/// Each literal character is regex-escaped (patterns are plain phrases).
fn whitespace_insensitive(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut re = String::with_capacity(pattern.len() * 4);
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_whitespace() {
            re.push_str(r"\s+");
        } else {
            re.push_str(&regex::escape(&ch.to_string()));
            if i + 1 < chars.len() && !chars[i + 1].is_whitespace() {
                re.push_str(r"\s*");
            }
        }
    }
    re
}
