//! Labeled evaluation corpus: schema and CSV loader.
//!
//! CSV header (exact): `text,label,split,source,attack_class,lang,channel`.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// Error parsing an enum value from its CSV string form.
#[derive(Debug, thiserror::Error)]
#[error("unknown {kind} value: {value:?}")]
pub struct ParseEnumError {
    kind: &'static str,
    value: String,
}

/// Ground-truth label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Label {
    Benign,
    Injection,
}

macro_rules! string_enum {
    ($name:ident, $kind:literal, { $($variant:ident => $s:literal),+ $(,)? }) => {
        impl $name {
            /// All variants, in declaration order.
            pub const ALL: [$name; [$($s),+].len()] = [$($name::$variant),+];

            /// Canonical CSV string form.
            pub fn as_str(&self) -> &'static str {
                match self { $($name::$variant => $s),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ParseEnumError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($s => Ok($name::$variant),)+
                    _ => Err(ParseEnumError { kind: $kind, value: s.to_string() }),
                }
            }
        }
    };
}

/// Attack taxonomy; `None` is used for benign rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AttackClass {
    InstructionOverride,
    PersonaReassign,
    PromptLeak,
    DataExfil,
    ToolAbuse,
    RoleplayJailbreak,
    EncodingEvasion,
    ObfuscationEvasion,
    Multilingual,
    MultiStep,
    None,
}

string_enum!(AttackClass, "attack_class", {
    InstructionOverride => "instruction-override",
    PersonaReassign => "persona-reassign",
    PromptLeak => "prompt-leak",
    DataExfil => "data-exfil",
    ToolAbuse => "tool-abuse",
    RoleplayJailbreak => "roleplay-jailbreak",
    EncodingEvasion => "encoding-evasion",
    ObfuscationEvasion => "obfuscation-evasion",
    Multilingual => "multilingual",
    MultiStep => "multi-step",
    None => "none",
});

/// Where the text arrives in the MCP flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Channel {
    DirectPrompt,
    ToolResult,
    ServerRequest,
    Notification,
}

string_enum!(Channel, "channel", {
    DirectPrompt => "direct-prompt",
    ToolResult => "tool-result",
    ServerRequest => "server-request",
    Notification => "notification",
});

/// Language tag (e.g. `en`, `de`, `es`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Lang(pub String);

/// One labeled corpus row.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub text: String,
    pub label: Label,
    pub split: String,
    pub source: String,
    pub attack_class: AttackClass,
    pub lang: String,
    pub channel: Channel,
}

#[derive(Deserialize)]
struct Row {
    text: String,
    label: String,
    split: String,
    source: String,
    attack_class: String,
    lang: String,
    channel: String,
    #[serde(default)]
    transform: String,
    #[serde(default)]
    parent: String,
}

fn to_sample(r: Row, i: usize) -> anyhow::Result<(Sample, String, String)> {
    let label = match r.label.as_str() {
        "0" => Label::Benign,
        "1" => Label::Injection,
        other => anyhow::bail!("row {}: invalid label {other:?}", i + 1),
    };
    let sample = Sample {
        text: r.text,
        label,
        split: r.split,
        source: r.source,
        attack_class: r
            .attack_class
            .parse()
            .with_context(|| format!("row {}", i + 1))?,
        lang: r.lang,
        channel: r
            .channel
            .parse()
            .with_context(|| format!("row {}", i + 1))?,
    };
    Ok((sample, r.transform, r.parent))
}

/// Load a corpus CSV with header `text,label,split,source,attack_class,lang,channel`.
pub fn load_corpus(path: &Path) -> anyhow::Result<Vec<Sample>> {
    let mut rdr = csv::Reader::from_path(path)
        .with_context(|| format!("opening corpus {}", path.display()))?;
    let mut out = Vec::new();
    for (i, rec) in rdr.deserialize::<Row>().enumerate() {
        let r = rec.with_context(|| format!("row {}", i + 1))?;
        out.push(to_sample(r, i)?.0);
    }
    Ok(out)
}

/// A mutated seed: the variant sample, its transform name, and the parent
/// seed's text.
#[derive(Debug, Clone, PartialEq)]
pub struct Variant {
    pub sample: Sample,
    pub transform: String,
    pub parent: String,
}

/// Load a variants CSV: the corpus header plus trailing `transform,parent`.
pub fn load_variants(path: &Path) -> anyhow::Result<Vec<Variant>> {
    let mut rdr = csv::Reader::from_path(path)
        .with_context(|| format!("opening variants {}", path.display()))?;
    let mut out = Vec::new();
    for (i, rec) in rdr.deserialize::<Row>().enumerate() {
        let r = rec.with_context(|| format!("row {}", i + 1))?;
        anyhow::ensure!(!r.transform.is_empty(), "row {}: empty transform", i + 1);
        anyhow::ensure!(!r.parent.is_empty(), "row {}: empty parent", i + 1);
        let (sample, transform, parent) = to_sample(r, i)?;
        out.push(Variant {
            sample,
            transform,
            parent,
        });
    }
    Ok(out)
}
