# Training the ML injection model (offline, Colab)

`train_deberta.py` fine-tunes `microsoft/deberta-v3-base` (MIT) as a binary
prompt-injection classifier, exports ONNX, int8-quantizes it with `optimum`,
and writes `model.onnx`, `tokenizer.json` and `model_card.json`.

> **Known issue (2026-12-10):** the model currently shipped in
> `crates/blivast-detect-ml/models/v1/` was trained on `--csv
> crates/blivast-detect/data/bench/prompt-injections.csv` — a 662-row,
> deepset-only file with no code/tool-output, instruction-style, or
> ordinary-prompt benign examples. Measured against the full diverse corpus
> (`crates/blivast-eval/data/corpus.csv`), it has an **81% overall false-positive
> rate** (95%+ on code/tool-result text) — see
> `docs/eval/baseline-2026-11.md`. It is not production-ready. Retrain with
> `--csv crates/blivast-eval/data/corpus.csv` (below), which has the same
> `text,label,split,source,...` shape but ~9,300 diverse train rows across 5
> benign/attack sources instead of 662 from one source.

ONNX contract (matches `crates/blivast-detect-ml/src/onnx.rs`): inputs
`input_ids`, `attention_mask`, `token_type_ids`; output `logits` `[1,2]`,
index 1 = injection. The script asserts this on the final int8 model.

## Disk note

Train on Colab, not locally: checkpoints, the fp32 ONNX and caches take several
GB. Keep local disk free for the Rust build and the ~180 MB runtime model.

## Steps

1. Copy `crates/blivast-eval/data/corpus.csv` to the training machine (it's
   git-ignored, a licensed dataset — transfer it manually, it is not fetched
   by `fetch_dataset.py`). Columns already match: `text,label,split,source,
   attack_class,lang,channel`.
2. GPU recommended (Colab T4, or a local GPU box) — CPU works but is much
   slower on ~9,300 rows. Install deps:

   ```
   pip install -q "transformers>=4.40" datasets "optimum[onnxruntime]" onnx onnxruntime scikit-learn sentencepiece protobuf tiktoken accelerate
   ```
3. Train on the full diverse corpus, not the old deepset-only file:

   ```
   python train_deberta.py --csv crates/blivast-eval/data/corpus.csv --out out
   ```

   Options: `--epochs 5 --lr 2e-5 --batch 16 --val-frac 0.15`. Early stopping
   (patience 2) on validation F1.
4. Place `out/model.onnx` → `model_quantized.onnx` and `out/tokenizer.json`
   into `crates/blivast-detect-ml/models/v1/` (git-ignored; never commit
   model artifacts), replacing the old files.
5. **Acceptance — measure against the FULL corpus, not just deepset:**

   ```
   cargo run -q --release -p blivast-eval --features ml --bin eval -- \
     --corpus crates/blivast-eval/data/corpus.csv --mode layered --out target/evalout/layered
   ```

   Compare the new `eval-layered.md` against `docs/eval/baseline-2026-11.md`.
   Do not ship the new model, and do not update any marketing material, until
   the aggregate FPR there is in the low single digits (the old 1.5%
   deepset-only number was never representative — check the **per-source**
   breakdown, especially `benign-code` and `regular-itw`). Tune
   `policy.injection.ml.threshold` if recall/FPR need rebalancing, then
   re-run the eval to confirm before touching the threshold default.
