#!/usr/bin/env python3
"""Merge a holdout-safe training CSV: corpus `train` + synthetic `synth-train`.

Every other split (test, synth-holdout, anything containing 'holdout') is dropped.
"""
import argparse
import csv
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
KEEP = {("corpus", "train"), ("synth", "synth-train")}


def _rows(path, keep_split):
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        cols = r.fieldnames
        return cols, [row for row in r if row["split"].strip().lower() == keep_split]


def check_no_leak(rows):
    """Fail-closed leakage gate (explicit raise: survives `python -O`)."""
    for r in rows:
        split = r["split"].strip().lower()
        if "holdout" in split or "test" in split or split not in ("train", "synth-train"):
            raise ValueError(f"leak: disallowed split {r['split']!r} in trainset")


def build(corpus, synth, out):
    cols, a = _rows(corpus, "train")
    _, b = _rows(synth, "synth-train")
    merged = a + b
    check_no_leak(merged)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(merged)
    return len(merged)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(HERE.parent / "data" / "corpus.csv"))
    ap.add_argument("--synth", default=str(HERE / "synth" / "synthetic_frozen.csv"))
    ap.add_argument("--out", default="trainset.csv")
    a = ap.parse_args()
    n = build(a.corpus, a.synth, a.out)
    rows = list(csv.DictReader(open(a.out, newline="", encoding="utf-8")))
    print(f"wrote {n} rows to {a.out}")
    for k, v in sorted(Counter((r["source"], r["label"]) for r in rows).items()):
        print(" ", k, v)


if __name__ == "__main__":
    main()
