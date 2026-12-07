# Training the ML injection model (offline, Colab)

`train_deberta.py` fine-tunes `microsoft/deberta-v3-base` (MIT) as a binary
prompt-injection classifier on the deepset **train** split only, exports ONNX,
int8-quantizes it with `optimum`, and writes `model.onnx`, `tokenizer.json`
and `model_card.json`.

ONNX contract (matches `crates/blivast-detect-ml/src/onnx.rs`): inputs
`input_ids`, `attention_mask`, `token_type_ids`; output `logits` `[1,2]`,
index 1 = injection. The script asserts this on the final int8 model.

## Disk note

Train on Colab, not locally: checkpoints, the fp32 ONNX and caches take several
GB. Keep local disk free for the Rust build and the ~180 MB runtime model.

## Steps

1. Get the data CSV locally (`python examples/benchmark/fetch_dataset.py`) and
   upload `prompt-injections.csv` to Colab (columns `text,label,split`).
2. New Colab notebook, Runtime > Change runtime type > T4 GPU.
3. Upload `train_deberta.py`, then run:

   ```
   !pip install -q "transformers>=4.40" datasets "optimum[onnxruntime]" onnx onnxruntime scikit-learn sentencepiece protobuf tiktoken accelerate
   !python train_deberta.py --csv prompt-injections.csv --out out
   ```

   Options: `--epochs 5 --lr 2e-5 --batch 16 --val-frac 0.15`. Early stopping
   (patience 2) on validation F1.
4. Download `out/model.onnx`, `out/tokenizer.json`, `out/model_card.json`.
5. Place them in `crates/blivast-detect-ml/models/v1/` (git-ignored; never
   commit model artifacts).
6. Acceptance (manual, not a CI gate):

   ```
   cargo run -p blivast-detect-ml --features ml --example benchmark -- "" layered test
   ```

   Expect recall >= 0.70 and benign FPR <= 0.02 on the held-out test split.
   Tune `policy.injection.ml.threshold` on the train split if needed.
