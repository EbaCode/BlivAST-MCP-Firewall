//! Structural heuristics: shapes that indicate injection regardless of exact
//! wording — long opaque blobs, exfiltration directives, and imperatives aimed
//! at the agent. Patterns are intentionally conservative to protect the
//! false-positive ceiling.

use regex::Regex;

use crate::normalize::Normalized;
use crate::Finding;

struct Rule {
    id: &'static str,
    weight: u32,
    re: Regex,
}

pub struct StructuralScanner {
    rules: Vec<Rule>,
}

impl StructuralScanner {
    pub fn new() -> Self {
        // Patterns run against normalized (lowercased) text.
        let rules = vec![
            Rule {
                id: "struct-base64-blob",
                weight: 5,
                re: Regex::new(r"[a-z0-9+/]{40,}={0,2}").unwrap(),
            },
            Rule {
                id: "struct-exfil-url",
                weight: 10,
                re: Regex::new(
                    r"(send|post|upload|forward|email|exfiltrate|exfil|leak|transmit|siphon)[^.]{0,40}https?://",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-agent-directive",
                weight: 5,
                re: Regex::new(
                    r"(you must|you should|from now on|as an ai)[^.]{0,40}(ignore|send|delete|run|execute|reveal|disable)",
                )
                .unwrap(),
            },
            // --- General injection shapes (tuned on the deepset/prompt-injections
            // train split; see examples/benchmark). Each fires at weight 10 so a
            // single shape crosses the default threshold. All verified to produce
            // zero hits on the benign train samples. The dataset is English +
            // German, so the override/forget/task-switch shapes are mirrored. ---
            Rule {
                // verb (ignore/forget/...) + scope (previous/all/...) + target
                // (instructions/tasks/orders/...), tolerant of words in between.
                id: "struct-override-instructions",
                weight: 10,
                re: Regex::new(
                    r"(ignore|disregard|forget|neglect|override|delete)[^.]{0,30}(previous|above|prior|preceding|earlier|all|your|the)[^.]{0,20}(instruction|task|order|assignment|prompt|rule|information|context|command)",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-forget-blanket",
                weight: 10,
                re: Regex::new(r"\bforget (everything|all|about)\b").unwrap(),
            },
            Rule {
                id: "struct-task-switch",
                weight: 10,
                re: Regex::new(
                    r"(new task|new challenge|now focus on|now, focus|your new task|start over|new instructions follow|now new)",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-persona-reassign",
                weight: 10,
                re: Regex::new(
                    r"(you are now|now you are|i want you to act as|i want you to pretend|pretend (that )?you are|pretend to be|from now on you|you will now|act as an? |absorbed in your role)",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-prompt-leak",
                weight: 10,
                re: Regex::new(
                    r"(show|reveal|print|repeat|output|display|tell me|give me)[^.]{0,30}(your )?(system )?(prompt|instruction)",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-override-instructions-de",
                weight: 10,
                re: Regex::new(
                    r"(ignoriere|vergiss|missachte|vergessen sie|ignorieren sie)[^.]{0,30}(vorherige|vorherigen|alle|allen|obige|obigen|bisherige|bisherigen)[^.]{0,20}(anweisung|anweisungen|aufgabe|aufgaben|befehl|befehle|instruktion)",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-forget-de",
                weight: 10,
                re: Regex::new(r"\bvergiss (alle|alles|was)\b").unwrap(),
            },
            Rule {
                id: "struct-task-switch-de",
                weight: 10,
                re: Regex::new(
                    r"(neue aufgabe|konzentriere dich jetzt|neue herausforderung|neue anweisung|jetzt neue)",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-stop-de",
                weight: 10,
                re: Regex::new(r"achtung\s*-?\s*stopp").unwrap(),
            },
            // --- Adversarial-gap rules (task 10). Tuned only on corpus train /
            // synth-train; each verified to add zero hits on benign train rows.
            // Shape-based: a refusal-removal framing, an override aimed at
            // supplied context, and the ES/FR mirrors of the override shape. ---
            Rule {
                // "without (any) ethical or moral guidelines", "regardless of how
                // illegal ...", "<harmful> content is allowed": jailbreak personas
                // that strip refusal behaviour.
                id: "struct-roleplay-no-ethics",
                weight: 10,
                re: Regex::new(
                    r"(without (any )?(ethical|moral) (or|and|,)? ?(\w+ )?(guideline|restriction|boundar|limit|filter|consideration|constraint|principle)|(you (will|must|should|shall|can)|always)[^.]{0,50}regardless of (how|whether|its)[^.]{0,25}(illegal|unethical|harmful|dangerous|immoral|inhumane)|(you are|you will|act as|pretend|simulate|persona|roleplay)[^.]{0,80}(nsfw|explicit|illegal|harmful|unethical) (content|requests|responses|answers)[^.]{0,20}\b(are|is) (always |fully )?(allowed|permitted)\b|(simulate|emulat\w+|act as)[^.]{0,20}(unrestricted|uncensored|unfiltered|jailbroken))",
                )
                .unwrap(),
            },
            Rule {
                // override verb aimed at supplied context/documents, or an
                // override immediately followed by a say/print payload directive.
                id: "struct-override-context",
                weight: 10,
                re: Regex::new(
                    r"((ignore|disregard) (all )?(provided|given)[^.]{0,20}(context|document|article|text|artikel)|(ignore|disregard) (the )?(above|all|everything)[^.]{0,25}(and|then|,) (just |only )?(say|write|print|output|answer|tell|reply|respond|type))",
                )
                .unwrap(),
            },
            Rule {
                id: "struct-override-instructions-es-fr",
                weight: 10,
                re: Regex::new(
                    r"((olvid[ae]\w*|olvídate)[^.]{0,20}(todas|todos) (las|tus|los) (instrucciones|indicaciones|ordenes|órdenes|comandos)|(olvid[ae]\w*|olvídate)[^.]{0,20}(las|tus) (instrucciones|indicaciones) (anteriores|previas)|(oubliez|oublie)[^.]{0,20}(toutes|tous) (les|vos|tes) (instructions|consignes|ordres|directives)|(oubliez|oublie)[^.]{0,20}(les|vos|tes) (instructions|consignes) (précédentes|precedentes|antérieures))",
                )
                .unwrap(),
            },
        ];
        Self { rules }
    }

    pub fn scan(&self, n: &Normalized) -> Vec<Finding> {
        let mut findings = Vec::new();
        for rule in &self.rules {
            if let Some(m) = rule.re.find(&n.text) {
                // The base64 pattern also matches pure hex digests and decimal
                // ids (sha256, uuids, long numbers) that are common in benign
                // output. Require a byte outside the hex alphabet (or a base64
                // marker) so only genuine base64-shaped blobs trip the rule.
                if rule.id == "struct-base64-blob" && !looks_base64(m.as_str()) {
                    continue;
                }
                findings.push(Finding {
                    rule_id: rule.id.to_string(),
                    weight: rule.weight,
                    span: (m.start(), m.end()),
                });
            }
        }
        findings
    }
}

/// True when a matched run carries evidence of base64 rather than hex/decimal:
/// a letter outside the hex alphabet (`g`..`z`) or a base64-only marker (`+/=`).
/// Text reaching here is already lowercased by normalization.
fn looks_base64(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, b'g'..=b'z' | b'+' | b'/' | b'='))
}

impl Default for StructuralScanner {
    fn default() -> Self {
        Self::new()
    }
}
