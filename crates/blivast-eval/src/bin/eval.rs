//! `eval evasion --seeds <csv> --variants <csv> [--mode signatures|ml|layered] --out <dir>`
//! `eval pipeline --corpus <csv> [--mode signatures|ml|layered]`
//! `eval --corpus <csv> --mode signatures|ml|layered --out <dir>`

use std::path::PathBuf;

use blivast_detect::{Corpus, HeuristicDetector, InjectionDetector};
use blivast_eval::corpus::{load_corpus, load_variants};
use blivast_eval::pipeline_runner::run_pipeline;
use blivast_eval::report::write_report;
use blivast_eval::runner::{run_direct, run_evasion};

#[cfg(feature = "ml")]
fn load_onnx() -> anyhow::Result<blivast_detect_ml::OnnxDetector> {
    use anyhow::Context;
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("blivast-detect-ml")
        .join("models")
        .join("v1");
    let (model, tok) = (dir.join("model.onnx"), dir.join("tokenizer.json"));
    anyhow::ensure!(
        model.exists() && tok.exists(),
        "model not found in {}: expected model.onnx and tokenizer.json",
        dir.display()
    );
    let c =
        blivast_detect_ml::OnnxClassifier::load(&model, &tok).context("failed to load model")?;
    Ok(blivast_detect_ml::OnnxDetector::new(
        std::sync::Arc::new(c),
        0.5,
    ))
}

fn build_detector(mode: &str) -> anyhow::Result<Box<dyn InjectionDetector>> {
    let signatures = || HeuristicDetector::new(&Corpus::embedded(), 10);
    match mode {
        "signatures" => Ok(Box::new(signatures())),
        #[cfg(feature = "ml")]
        "ml" => Ok(Box::new(load_onnx()?)),
        #[cfg(feature = "ml")]
        "layered" => Ok(Box::new(blivast_detect::LayeredDetector::new(vec![
            Box::new(signatures()),
            Box::new(load_onnx()?),
        ]))),
        #[cfg(not(feature = "ml"))]
        "ml" | "layered" => anyhow::bail!("mode '{mode}' requires building with --features ml"),
        other => anyhow::bail!("unknown mode '{other}' (expected signatures|ml|layered)"),
    }
}

async fn evasion_cmd(args: Vec<String>) -> anyhow::Result<()> {
    let (mut seeds, mut variants) = (None, None);
    let mut mode = "signatures".to_string();
    let mut out = PathBuf::from("eval-out");
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| {
            it.next()
                .ok_or_else(|| anyhow::anyhow!("{name} requires a value"))
        };
        match a.as_str() {
            "--seeds" => seeds = Some(PathBuf::from(val("--seeds")?)),
            "--variants" => variants = Some(PathBuf::from(val("--variants")?)),
            "--mode" => mode = val("--mode")?,
            "--out" => out = PathBuf::from(val("--out")?),
            other => anyhow::bail!("unknown argument '{other}'"),
        }
    }
    let seeds = load_corpus(&seeds.ok_or_else(|| anyhow::anyhow!("--seeds <csv> is required"))?)?;
    let variants =
        load_variants(&variants.ok_or_else(|| anyhow::anyhow!("--variants <csv> is required"))?)?;
    let detector = build_detector(&mode)?;
    let r = run_evasion(detector.as_ref(), &seeds, &variants).await;
    if r.orphaned > 0 {
        eprintln!(
            "WARNING: {} variant(s) have a `parent` matching no seed",
            r.orphaned
        );
    }
    std::fs::create_dir_all(&out)?;
    let mut rows: Vec<_> = r.by_transform.iter().collect();
    rows.sort_by(|a, b| a.0.cmp(b.0));
    let mut md = format!(
        "# Evasion report\n\nmode: {mode}\n\nevasion_rate: {:.4}\n\neligible: {} skipped: {} (orphaned: {})\n\n| transform | evasion_rate |\n|---|---|\n",
        r.evasion_rate, r.eligible, r.skipped, r.orphaned
    );
    for (k, v) in &rows {
        md.push_str(&format!("| {k} | {v:.4} |\n"));
    }
    md.push_str(
        "\nVariants CSV: corpus columns plus trailing `transform`,`parent`; `parent` = parent seed text.\n",
    );
    let path = out.join("evasion.md");
    std::fs::write(&path, md)?;
    println!(
        "mode={mode} evasion_rate={:.4} eligible={} skipped={} orphaned={}",
        r.evasion_rate, r.eligible, r.skipped, r.orphaned
    );
    println!("report: {}", path.display());
    if r.eligible == 0 {
        eprintln!(
            "ERROR: no eligible variants (all {} skipped); the 0.0 rate is meaningless. Check seeds are caught injections and variants' `parent` matches seed text.",
            r.skipped
        );
        std::process::exit(2);
    }
    Ok(())
}

async fn pipeline_cmd(args: Vec<String>) -> anyhow::Result<()> {
    let mut corpus = None;
    let mut mode = "signatures".to_string();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| {
            it.next()
                .ok_or_else(|| anyhow::anyhow!("{name} requires a value"))
        };
        match a.as_str() {
            "--corpus" => corpus = Some(PathBuf::from(val("--corpus")?)),
            "--mode" => mode = val("--mode")?,
            other => anyhow::bail!("unknown argument '{other}'"),
        }
    }
    let samples =
        load_corpus(&corpus.ok_or_else(|| anyhow::anyhow!("--corpus <csv> is required"))?)?;
    let detector: std::sync::Arc<dyn InjectionDetector> = build_detector(&mode)?.into();
    let m = run_pipeline(detector, &samples).await.aggregate();
    println!(
        "mode={mode} pipeline precision={:.4} recall={:.4} f1={:.4} fpr={:.4}",
        m.precision, m.recall, m.f1, m.fpr
    );
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("pipeline") {
        return pipeline_cmd(std::env::args().skip(2).collect()).await;
    }
    if std::env::args().nth(1).as_deref() == Some("evasion") {
        return evasion_cmd(std::env::args().skip(2).collect()).await;
    }
    let mut corpus: Option<PathBuf> = None;
    let mut mode = "signatures".to_string();
    let mut out = PathBuf::from("eval-out");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = |name: &str| {
            args.next()
                .ok_or_else(|| anyhow::anyhow!("{name} requires a value"))
        };
        match a.as_str() {
            "--corpus" => corpus = Some(PathBuf::from(val("--corpus")?)),
            "--mode" => mode = val("--mode")?,
            "--out" => out = PathBuf::from(val("--out")?),
            other => anyhow::bail!("unknown argument '{other}'"),
        }
    }
    let corpus = corpus.ok_or_else(|| anyhow::anyhow!("--corpus <csv> is required"))?;
    let samples = load_corpus(&corpus)?;
    let detector = build_detector(&mode)?;
    let (matrix, lat) = run_direct(detector.as_ref(), &samples).await;

    std::fs::create_dir_all(&out)?;
    let csv = out.join(format!("eval-{mode}.csv"));
    write_report(&matrix, &lat, &csv)?;

    let m = matrix.aggregate();
    println!(
        "mode={mode} samples={} precision={:.4} recall={:.4} f1={:.4} fpr={:.4} p50={}us p95={}us",
        samples.len(),
        m.precision,
        m.recall,
        m.f1,
        m.fpr,
        lat.p50_us,
        lat.p95_us
    );
    println!("report: {}", csv.display());
    Ok(())
}
