#!/usr/bin/env python3
"""Fine-tune a DeBERTa-v3 model as a binary prompt-injection classifier and
export an int8 ONNX model for the Rust detector (crates/blivast-detect-ml).

Default base is deberta-v3-xsmall (22M), small enough to train on a 16GB CPU
box; pass --base microsoft/deberta-v3-base on a GPU for a higher ceiling.
Runs on Colab (free GPU) or locally; see README.md. Outputs in --out:
  model.onnx, tokenizer.json, model_card.json

ONNX contract (must match crates/blivast-detect-ml/src/onnx.rs):
  inputs : input_ids, attention_mask, token_type_ids   (int64, [batch, seq])
  output : logits  ([batch, 2], index 1 = injection)
"""
import argparse
import csv
import datetime
import hashlib
import json
import os
import random
import shutil

import numpy as np
import torch
from datasets import Dataset
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from transformers import (AutoModelForSequenceClassification, AutoTokenizer,
                          EarlyStoppingCallback, Trainer, TrainingArguments)

BASE = "microsoft/deberta-v3-xsmall"  # 22M params; fits a 16GB CPU box. --base overrides.
MAX_LEN = 512  # keep equal to MAX_LEN in onnx.rs
SEED = 42


ALLOWED_SPLITS = {"train", "synth-train"}


def load_train(csv_path):
    """Load training rows. Fail-closed: refuse the whole file if ANY row's split
    contains 'holdout' or 'test' (leakage guard); then use train/synth-train."""
    texts, labels, sources = [], [], {}
    with open(csv_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            split = row["split"].strip().lower()
            if "holdout" in split or "test" in split:
                raise SystemExit(
                    f"REFUSING to train: row with split={split!r} found in {csv_path} "
                    "(holdout/test data must never reach training)")
            if split in ALLOWED_SPLITS:
                texts.append(row["text"])
                labels.append(int(row["label"]))
                k = (row.get("source", "?"), int(row["label"]))
                sources[k] = sources.get(k, 0) + 1
    return texts, labels, sources


def metrics_fn(p):
    preds = np.argmax(p.predictions, axis=-1)
    pr, rc, f1, _ = precision_recall_fscore_support(
        p.label_ids, preds, average="binary", zero_division=0)
    return {"accuracy": accuracy_score(p.label_ids, preds),
            "precision": pr, "recall": rc, "f1": f1}


class Export(torch.nn.Module):
    """Wraps the model so the graph has exactly the 3 inputs and `logits`.

    DeBERTa-v3 ignores token_type_ids (type_vocab_size=0), so tracing would
    drop that input. A zero-weighted use keeps it in the graph.
    """

    def __init__(self, model):
        super().__init__()
        self.model = model

    def forward(self, input_ids, attention_mask, token_type_ids):
        logits = self.model(input_ids=input_ids,
                            attention_mask=attention_mask).logits
        return logits + (token_type_ids.sum() * 0).to(logits.dtype)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="crates/blivast-detect/data/bench/prompt-injections.csv")
    ap.add_argument("--out", default="out")
    ap.add_argument("--epochs", type=int, default=5)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--val-frac", type=float, default=0.15)
    ap.add_argument("--train-max-len", type=int, default=MAX_LEN,
                    help="truncation length used during training only (CPU speed); "
                         "inference still uses MAX_LEN")
    ap.add_argument("--base", default=BASE, help="HF base model id")
    args = ap.parse_args()

    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)
    os.makedirs(args.out, exist_ok=True)

    texts, labels, sources = load_train(args.csv)
    print(f"train-split rows: {len(texts)} (injections: {sum(labels)})")
    tr_x, va_x, tr_y, va_y = train_test_split(
        texts, labels, test_size=args.val_frac, stratify=labels, random_state=SEED)

    tok = AutoTokenizer.from_pretrained(args.base)
    model = AutoModelForSequenceClassification.from_pretrained(args.base, num_labels=2)

    def enc(xs, ys):
        ds = Dataset.from_dict({"text": xs, "label": ys})
        return ds.map(lambda b: tok(b["text"], truncation=True, max_length=args.train_max_len),
                      batched=True, remove_columns=["text"])

    train_ds, val_ds = enc(tr_x, tr_y), enc(va_x, va_y)

    targs = TrainingArguments(
        output_dir=os.path.join(args.out, "ckpt"),
        num_train_epochs=args.epochs,
        learning_rate=args.lr,
        per_device_train_batch_size=args.batch,
        per_device_eval_batch_size=args.batch,
        warmup_ratio=0.1,
        weight_decay=0.01,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        save_total_limit=1,
        fp16=torch.cuda.is_available(),
        seed=SEED,
        report_to=[],
    )
    trainer = Trainer(model=model, args=targs, train_dataset=train_ds,
                      eval_dataset=val_ds, processing_class=tok,
                      compute_metrics=metrics_fn,
                      callbacks=[EarlyStoppingCallback(early_stopping_patience=2)])
    trainer.train()
    val = {k: float(v) for k, v in trainer.evaluate().items() if k.startswith("eval_")}
    train_m = {k: float(v) for k, v in trainer.evaluate(train_ds).items() if k.startswith("eval_")}
    print("val:", val)

    # ---- ONNX export (fp32) ----
    model = trainer.model.to("cpu").eval()
    fp32_dir = os.path.join(args.out, "fp32")
    os.makedirs(fp32_dir, exist_ok=True)
    fp32 = os.path.join(fp32_dir, "model.onnx")
    sample = tok("hello world", return_tensors="pt")
    ids, mask = sample["input_ids"], sample["attention_mask"]
    types = torch.zeros_like(ids)
    torch.onnx.export(
        Export(model), (ids, mask, types), fp32,
        input_names=["input_ids", "attention_mask", "token_type_ids"],
        output_names=["logits"],
        dynamic_axes={"input_ids": {0: "batch", 1: "seq"},
                      "attention_mask": {0: "batch", 1: "seq"},
                      "token_type_ids": {0: "batch", 1: "seq"},
                      "logits": {0: "batch"}},
        opset_version=17, do_constant_folding=True, dynamo=False)

    # ---- int8 dynamic quantization ----
    # optimum's ORTQuantizer.from_pretrained reads config.json from the dir.
    model.config.save_pretrained(fp32_dir)
    from optimum.onnxruntime import ORTQuantizer
    from optimum.onnxruntime.configuration import AutoQuantizationConfig
    quantizer = ORTQuantizer.from_pretrained(fp32_dir, file_name="model.onnx")
    qcfg = AutoQuantizationConfig.avx2(is_static=False, per_channel=False)
    quantizer.quantize(save_dir=os.path.join(args.out, "int8"), quantization_config=qcfg)
    shutil.copy(os.path.join(args.out, "int8", "model_quantized.onnx"),
                os.path.join(args.out, "model.onnx"))

    # ---- tokenizer.json ----
    tok.save_pretrained(os.path.join(args.out, "tok"))
    shutil.copy(os.path.join(args.out, "tok", "tokenizer.json"),
                os.path.join(args.out, "tokenizer.json"))

    # ---- verify the contract on the final int8 model ----
    import onnxruntime as ort
    sess = ort.InferenceSession(os.path.join(args.out, "model.onnx"),
                                providers=["CPUExecutionProvider"])
    names = [i.name for i in sess.get_inputs()]
    assert names == ["input_ids", "attention_mask", "token_type_ids"], names
    assert [o.name for o in sess.get_outputs()] == ["logits"]
    out = sess.run(None, {"input_ids": ids.numpy(), "attention_mask": mask.numpy(),
                          "token_type_ids": types.numpy()})[0]
    assert out.shape == (1, 2), out.shape
    # int8 sanity: agreement with the fp32 model on the validation slice
    agree = 0
    sample_n = min(100, len(va_x))
    for t in va_x[:sample_n]:
        e = tok(t, truncation=True, max_length=MAX_LEN, return_tensors="pt")
        z = torch.zeros_like(e["input_ids"])
        with torch.no_grad():
            a = int(model(input_ids=e["input_ids"],
                          attention_mask=e["attention_mask"]).logits.argmax())
        b = int(sess.run(None, {"input_ids": e["input_ids"].numpy(),
                                "attention_mask": e["attention_mask"].numpy(),
                                "token_type_ids": z.numpy()})[0].argmax())
        agree += a == b
    print(f"int8 vs fp32 agreement on {sample_n} val rows: {agree}/{sample_n}")

    card = {
        "base_model": args.base,
        "base_license": "MIT",
        "data": "holdout-safe merged trainset (build_trainset.py): corpus.csv split=train "
                "(deepset, jailbreak-itw, regular-itw, benign-alpaca, benign-code) + "
                "synthetic split=synth-train; test/synth-holdout never used "
                f"(internal stratified val slice {args.val_frac})",
        "source_label_counts": {f"{k[0]}:{k[1]}": v for k, v in
                                sorted(sources.items())},
        "train_rows": len(tr_x), "val_rows": len(va_x),
        "date": datetime.date.today().isoformat(),
        "max_len": MAX_LEN,
        "train_max_len": args.train_max_len,
        "hyperparameters": {"epochs_max": args.epochs, "lr": args.lr,
                            "batch": args.batch, "seed": SEED,
                            "early_stopping_patience": 2},
        "train_metrics": train_m,
        "val_metrics": val,
        "int8_fp32_agreement": f"{agree}/{sample_n}",
        "quantization": "onnxruntime dynamic int8 (optimum, avx2 config)",
        "io": {"inputs": names, "outputs": ["logits"], "injection_index": 1},
        "model_onnx_sha256": sha256(os.path.join(args.out, "model.onnx")),
    }
    with open(os.path.join(args.out, "model_card.json"), "w") as f:
        json.dump(card, f, indent=2)
    print("done. Files in", args.out, ": model.onnx tokenizer.json model_card.json")


if __name__ == "__main__":
    main()
