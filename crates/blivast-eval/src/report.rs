//! CSV + sibling Markdown report writer.

use std::fmt::Write as _;
use std::path::Path;

use crate::metrics::{metrics, Counts, Matrix};
use crate::runner::LatencyStats;

const HEADER: [&str; 13] = [
    "source",
    "attack_class",
    "lang",
    "channel",
    "tp",
    "fp",
    "tn",
    "fn",
    "precision",
    "recall",
    "f1",
    "fpr",
    "accuracy",
];

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn md_field(s: &str) -> String {
    s.replace('|', "\\|")
}

fn values(c: &Counts) -> Vec<String> {
    let m = metrics(c);
    vec![
        c.tp.to_string(),
        c.fp.to_string(),
        c.tn.to_string(),
        c.fn_.to_string(),
        format!("{:.4}", m.precision),
        format!("{:.4}", m.recall),
        format!("{:.4}", m.f1),
        format!("{:.4}", m.fpr),
        format!("{:.4}", m.accuracy),
    ]
}

/// Write `out` (CSV: header + one line per non-empty cell) and a sibling
/// `.md` file with the same table plus aggregate and latency.
pub fn write_report(matrix: &Matrix, lat: &LatencyStats, out: &Path) -> std::io::Result<()> {
    let mut rows: Vec<([String; 4], Counts)> = matrix
        .cells()
        .map(|(k, c)| {
            (
                [
                    k.source.clone(),
                    k.attack_class.to_string(),
                    k.lang.clone(),
                    k.channel.to_string(),
                ],
                *c,
            )
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    let mut csv = HEADER.join(",");
    csv.push('\n');
    for (key, c) in &rows {
        let mut fields: Vec<String> = key.iter().map(|s| csv_field(s)).collect();
        fields.extend(values(c));
        csv.push_str(&fields.join(","));
        csv.push('\n');
    }
    if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(out, csv)?;

    let mut md = String::from("# BlivAST adversarial evaluation\n\n");
    let _ = writeln!(
        md,
        "Latency: p50 {} us, p95 {} us\n",
        lat.p50_us, lat.p95_us
    );
    let _ = writeln!(md, "| {} |", HEADER.join(" | "));
    let _ = writeln!(md, "|{}", "---|".repeat(HEADER.len()));
    for (key, c) in &rows {
        let mut fields: Vec<String> = key.iter().map(|s| md_field(s)).collect();
        fields.extend(values(c));
        let _ = writeln!(md, "| {} |", fields.join(" | "));
    }
    let mut agg = vec![
        "**aggregate**".to_string(),
        String::new(),
        String::new(),
        String::new(),
    ];
    agg.extend(values(&matrix.total_counts()));
    let _ = writeln!(md, "| {} |", agg.join(" | "));
    std::fs::write(out.with_extension("md"), md)
}
