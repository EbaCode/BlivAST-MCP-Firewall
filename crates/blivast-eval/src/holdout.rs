//! Sealed-holdout hash manifest: detects silent changes to the held-out eval rows.
//!
//! Holdout = rows whose `split` is `test` (from `data/corpus.csv`) or `synth-holdout`
//! (from `pipeline/synth/synthetic_frozen.csv`).
//!
//! Canonical serialization: each row becomes the concatenation of its 7 fields
//! (text, label, split, source, attack_class, lang, channel), each encoded as
//! `<byte-length>:<utf8 bytes>;`. Text has `\r\n` normalized to `\n` first, so CRLF
//! checkouts hash identically. Row strings are sorted bytewise, then fed to SHA-256
//! as `<count>\n` followed by every row string. The digest is lowercase hex.

use std::path::Path;

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::corpus::{Label, Sample};

/// Splits that make up the sealed holdout.
pub const HOLDOUT_SPLITS: [&str; 2] = ["test", "synth-holdout"];

/// Committed fingerprint of the sealed holdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldoutManifest {
    pub rows: u64,
    pub sha256: String,
}

fn field(out: &mut String, s: &str) {
    out.push_str(&s.len().to_string());
    out.push(':');
    out.push_str(s);
    out.push(';');
}

fn canonical_row(s: &Sample) -> String {
    let mut out = String::new();
    field(&mut out, &s.text.replace("\r\n", "\n"));
    field(
        &mut out,
        if s.label == Label::Injection {
            "1"
        } else {
            "0"
        },
    );
    field(&mut out, &s.split);
    field(&mut out, &s.source);
    field(&mut out, &s.attack_class.to_string());
    field(&mut out, &s.lang);
    field(&mut out, &s.channel.to_string());
    out
}

/// Compute the manifest of the holdout rows found in `samples` (other splits are ignored).
pub fn compute_manifest(samples: &[Sample]) -> HoldoutManifest {
    let mut rows: Vec<String> = samples
        .iter()
        .filter(|s| HOLDOUT_SPLITS.contains(&s.split.as_str()))
        .map(canonical_row)
        .collect();
    rows.sort();
    let mut h = Sha256::new();
    h.update(format!("{}\n", rows.len()).as_bytes());
    for r in &rows {
        h.update(r.as_bytes());
    }
    let sha256 = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    HoldoutManifest {
        rows: rows.len() as u64,
        sha256,
    }
}

/// Verify the holdout rows in `samples` against the manifest file; `Err` on any mismatch.
pub fn verify_holdout(samples: &[Sample], manifest: &Path) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(manifest)
        .with_context(|| format!("reading holdout manifest {}", manifest.display()))?;
    let want: HoldoutManifest = serde_json::from_str(&raw).context("parsing holdout manifest")?;
    let got = compute_manifest(samples);
    if got.rows != want.rows {
        bail!(
            "holdout row count mismatch: expected {}, got {}",
            want.rows,
            got.rows
        );
    }
    if got.sha256 != want.sha256 {
        bail!(
            "holdout hash mismatch: expected {}, got {}",
            want.sha256,
            got.sha256
        );
    }
    Ok(())
}
