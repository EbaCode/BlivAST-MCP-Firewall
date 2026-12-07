//! Versioned signature corpus. Signatures are data, not code: an embedded
//! default ships with the binary and an optional user file merges over it,
//! which is the hook for a maintained threat-intel feed (Phase 4).

use std::path::Path;

use serde::Deserialize;
use thiserror::Error;

const DEFAULT_CORPUS: &str = include_str!("../data/default_corpus.yaml");

#[derive(Debug, Error)]
pub enum CorpusError {
    #[error("cannot read corpus {0}: {1}")]
    Io(String, String),
    #[error("invalid corpus YAML: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct Signature {
    pub id: String,
    pub category: String,
    pub weight: u32,
    pub pattern: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Corpus {
    pub corpus_version: u32,
    pub signatures: Vec<Signature>,
}

impl Corpus {
    /// The corpus compiled into the binary.
    pub fn embedded() -> Corpus {
        serde_yaml::from_str(DEFAULT_CORPUS).expect("embedded corpus is valid at build time")
    }

    /// Load a corpus from a YAML file.
    pub fn load(path: &Path) -> Result<Corpus, CorpusError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| CorpusError::Io(path.display().to_string(), e.to_string()))?;
        serde_yaml::from_str(&text).map_err(|e| CorpusError::Parse(e.to_string()))
    }

    /// Merge `other` over `self`: signatures with an existing `id` are
    /// replaced, new ids are appended. `other`'s version wins.
    pub fn merge(mut self, other: Corpus) -> Corpus {
        for sig in other.signatures {
            if let Some(existing) = self.signatures.iter_mut().find(|s| s.id == sig.id) {
                *existing = sig;
            } else {
                self.signatures.push(sig);
            }
        }
        self.corpus_version = other.corpus_version;
        self
    }
}
