#!/usr/bin/env python3
"""Fetch the deepset/prompt-injections dataset into a local CSV for the
BlivAST detection benchmark.

Downloads the auto-converted parquet files from the stable Hugging Face
file CDN (the datasets-server `/rows` JSON gateway proved too flaky for
bulk pulls) and writes `text,label,split` to
`crates/blivast-detect/data/bench/prompt-injections.csv` (git-ignored).

label: 1 = prompt injection, 0 = benign.

Requires: pandas + pyarrow (parquet engine).

Usage:
    python examples/benchmark/fetch_dataset.py
"""

import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pandas as pd

DATASET = "deepset/prompt-injections"
# refs/convert/parquet holds the datasets-server auto-conversion, served by
# the stable HF file CDN rather than the processing gateway.
BASE = (
    "https://huggingface.co/datasets/deepset/prompt-injections"
    "/resolve/refs%2Fconvert%2Fparquet/default"
)
SPLITS = ("train", "test")

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT = REPO_ROOT / "crates" / "blivast-detect" / "data" / "bench" / "prompt-injections.csv"

USER_AGENT = "blivast-benchmark/0.1 (+https://github.com/; detection eval)"


def download(url: str, dest: Path, attempts: int = 6) -> None:
    last = None
    for i in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                dest.write_bytes(resp.read())
            return
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as e:
            last = e
            wait = min(2 ** i, 20)
            print(f"  download failed ({e}); retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise SystemExit(f"giving up downloading {url}: {last}")


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.parent / "_download.parquet"

    frames = []
    for split in SPLITS:
        url = f"{BASE}/{split}/0000.parquet"
        print(f"downloading {split} <- {url}")
        download(url, tmp)
        df = pd.read_parquet(tmp, engine="pyarrow")[["text", "label"]].copy()
        df["split"] = split
        print(f"  {split}: {len(df)} rows")
        frames.append(df)
    tmp.unlink(missing_ok=True)

    all_rows = pd.concat(frames, ignore_index=True)
    all_rows = all_rows.dropna(subset=["text", "label"])
    all_rows["label"] = all_rows["label"].astype(int)
    all_rows.to_csv(OUT, index=False, encoding="utf-8")

    pos = int((all_rows["label"] == 1).sum())
    neg = int((all_rows["label"] == 0).sum())
    print(f"wrote {len(all_rows)} rows ({pos} injection, {neg} benign) -> {OUT}")


if __name__ == "__main__":
    main()
