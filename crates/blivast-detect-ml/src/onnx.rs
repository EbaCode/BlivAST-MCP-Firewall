//! ONNX Runtime + HuggingFace tokenizer classifier.

use crate::Classifier;
use anyhow::{anyhow, Context, Result};
use ort::session::Session;
use ort::value::Tensor;
use std::path::Path;
use std::sync::Mutex;
use tokenizers::{Tokenizer, TruncationDirection, TruncationParams, TruncationStrategy};

const MAX_LEN: usize = 512;

pub struct OnnxClassifier {
    // `Session::run` needs `&mut self` in ort 2.x; serialize access.
    session: Mutex<Session>,
    tokenizer: Tokenizer,
    max_len: usize,
}

impl OnnxClassifier {
    /// Loads model + tokenizer. Any missing/unreadable/invalid file is an error (fail-closed at startup).
    pub fn load(model_path: &Path, tokenizer_path: &Path) -> Result<Self> {
        let mut tokenizer = Tokenizer::from_file(tokenizer_path)
            .map_err(|e| anyhow!("{e}"))
            .with_context(|| format!("loading tokenizer {}", tokenizer_path.display()))?;
        tokenizer
            .with_truncation(Some(TruncationParams {
                max_length: MAX_LEN,
                strategy: TruncationStrategy::LongestFirst,
                stride: 0,
                direction: TruncationDirection::Right,
            }))
            .map_err(|e| anyhow!("{e}"))
            .context("configuring tokenizer truncation")?;
        let session = Session::builder()
            .context("creating ONNX session builder")?
            .commit_from_file(model_path)
            .with_context(|| format!("loading ONNX model {}", model_path.display()))?;
        let classifier = Self {
            session: Mutex::new(session),
            tokenizer,
            max_len: MAX_LEN,
        };
        // Decision C: a wrong-shape / wrong-output model must fail at STARTUP
        // (fail-closed), not at first request. One smoke inference proves the
        // model honors the 2-class `logits` contract before we trust it.
        classifier
            .smoke_check()
            .with_context(|| format!("validating ONNX model {}", model_path.display()))?;
        Ok(classifier)
    }

    /// Runs one trivial inference and verifies the `logits` output exists, is a
    /// 2-class tensor (shape `[_, 2]`), and yields a finite probability. Any
    /// deviation is an `Err` so startup fails closed.
    fn smoke_check(&self) -> Result<()> {
        // A 1-token sequence, built the same way `prob` builds its tensors.
        let (shape, p) = self.run(&[0], &[1], &[0]).context("smoke inference")?;
        match shape.last() {
            Some(&2) if shape.len() >= 2 => {}
            _ => {
                return Err(anyhow!(
                    "model output 'logits' has shape {shape:?}, expected [_, 2] (2 classes)"
                ))
            }
        }
        if !p.is_finite() {
            return Err(anyhow!(
                "smoke inference produced non-finite probability {p}"
            ));
        }
        Ok(())
    }

    /// Core inference over already-encoded token ids. Returns the `logits`
    /// output shape and the softmax probability of the positive class.
    /// Never panics: a missing/anomalous output degrades to a handled `Err`.
    fn run(&self, ids: &[i64], mask: &[i64], types: &[i64]) -> Result<(Vec<i64>, f32)> {
        let n = ids.len();
        let ids = Tensor::from_array(([1usize, n], ids.to_vec()))?;
        let mask = Tensor::from_array(([1usize, n], mask.to_vec()))?;
        let types = Tensor::from_array(([1usize, n], types.to_vec()))?;
        let mut session = self
            .session
            .lock()
            .map_err(|_| anyhow!("onnx session mutex poisoned"))?;
        let outputs = session.run(ort::inputs![
            "input_ids" => ids,
            "attention_mask" => mask,
            "token_type_ids" => types,
        ])?;
        // Non-panicking lookup: a post-load anomaly becomes a handled Err.
        let logits_val = outputs
            .get("logits")
            .ok_or_else(|| anyhow!("model output 'logits' missing"))?;
        let (shape, logits) = logits_val.try_extract_tensor::<f32>()?;
        if logits.len() < 2 {
            return Err(anyhow!(
                "logits has {} elements, expected >= 2",
                logits.len()
            ));
        }
        let (l0, l1) = (logits[0], logits[1]);
        let m = l0.max(l1);
        let (e0, e1) = ((l0 - m).exp(), (l1 - m).exp());
        let p = e1 / (e0 + e1);
        if p.is_nan() {
            return Err(anyhow!("classifier produced NaN"));
        }
        Ok((shape.to_vec(), p))
    }
}

impl Classifier for OnnxClassifier {
    fn prob(&self, text: &str) -> Result<f32> {
        let enc = self
            .tokenizer
            .encode(text, true)
            .map_err(|e| anyhow!("{e}"))
            .context("tokenizing")?;
        let n = enc.get_ids().len().min(self.max_len);
        if n == 0 {
            // ort cannot build zero-length tensors; no tokens means nothing to classify.
            return Ok(0.0);
        }
        let to_i64 = |v: &[u32]| v.iter().take(n).map(|&x| x as i64).collect::<Vec<i64>>();
        let (_shape, p) = self.run(
            &to_i64(enc.get_ids()),
            &to_i64(enc.get_attention_mask()),
            &to_i64(enc.get_type_ids()),
        )?;
        Ok(p)
    }
}
