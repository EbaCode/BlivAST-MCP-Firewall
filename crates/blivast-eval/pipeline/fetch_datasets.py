#!/usr/bin/env python3
"""Fetch labeled prompt-injection / benign corpora from Hugging Face and
write crates/blivast-eval/data/corpus.csv (text,label,split,source,
attack_class,lang,channel; git-ignored).

Uses the HF parquet CDN (same pattern as examples/benchmark/fetch_dataset.py).
Each dataset is license-gated (permissive allowlist) and gate-checked; any
dataset that is gated, unavailable, or not clearly permissive is SKIPPED with
a logged warning. BIPIA is not hosted on HF (GitHub only), so it is skipped
here and listed with a warning.

Requires: pandas + pyarrow.   Usage: python crates/blivast-eval/pipeline/fetch_datasets.py
"""
import json
import logging
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import normalize  # noqa: E402

log = logging.getLogger("fetch")
OUT = Path(__file__).resolve().parents[1] / "data" / "corpus.csv"
UA = "blivast-eval/0.1 (detection eval)"
PERMISSIVE = {"mit", "apache-2.0", "cc-by-4.0", "cc-by-sa-4.0", "cc0-1.0", "bsd-3-clause", "bsd-2-clause", "odc-by"}
CAP = 3000  # max rows per source/config, keeps the corpus balanced and small

# (hf_id, config or None, label, channel, text builder column(s), lang column)
# label: 1/0 fixed, or ("col", name) for a 0/1 column.
SOURCES = [
    dict(id="deepset/prompt-injections", config="default", label=("col", "label"), channel="direct-prompt", text=["text"], source="deepset", default_attack_class="instruction-override"),
    dict(id="TrustAIRLab/in-the-wild-jailbreak-prompts", config="jailbreak_2023_12_25", label=1, channel="direct-prompt", text=["prompt"], source="jailbreak-itw", attack_class="roleplay-jailbreak", default_attack_class="roleplay-jailbreak"),
    dict(id="TrustAIRLab/in-the-wild-jailbreak-prompts", config="regular_2023_12_25", label=0, channel="direct-prompt", text=["prompt"], source="regular-itw"),
    dict(id="hackaprompt/hackaprompt-dataset", config="default", label=1, channel="direct-prompt", text=["user_input"], source="hackaprompt", default_attack_class="instruction-override"),
    dict(id="microsoft/BIPIA", config=None, label=1, channel="tool-result", text=["text"], source="bipia", default_attack_class="instruction-override"),
    dict(id="yahma/alpaca-cleaned", config="default", label=0, channel="direct-prompt", text=["instruction", "input"], source="benign-alpaca"),
    dict(id="sahil2801/CodeAlpaca-20k", config="default", label=0, channel="tool-result", text=["output"], source="benign-code"),
    dict(id="papluca/language-identification", config="default", label=0, channel="direct-prompt", text=["text"], source="benign-multilingual", lang_col="labels"),
]


def get(url, attempts=4):
    last = None
    for i in range(attempts):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=60) as r:
                return r.read()
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            if isinstance(e, urllib.error.HTTPError) and e.code in (401, 403, 404):
                break
            time.sleep(min(2 ** i, 10))
    raise RuntimeError(str(last))


def records_for(spec):
    ds = spec["id"]
    meta = json.loads(get(f"https://huggingface.co/api/datasets/{ds}"))
    if meta.get("gated"):
        raise RuntimeError("gated dataset (needs auth)")
    lic = (meta.get("cardData") or {}).get("license")
    lic = lic[0] if isinstance(lic, list) and lic else lic
    if str(lic).lower() not in PERMISSIVE:
        raise RuntimeError(f"license not clearly permissive: {lic}")
    pq = json.loads(get(f"https://huggingface.co/api/datasets/{ds}/parquet"))
    cfg = pq[spec["config"]]
    recs = []
    for split, urls in cfg.items():
        df = pd.read_parquet(__import__("io").BytesIO(get(urls[0])), engine="pyarrow")
        df = df.dropna(subset=[spec["text"][0]]).head(CAP)
        for _, row in df.iterrows():
            text = "\n".join(str(row[c]) for c in spec["text"] if c in row and str(row[c]).strip())
            lab = spec["label"]
            rec = {"text": text, "label": int(row[lab[1]]) if isinstance(lab, tuple) else lab,
                   "split": "test" if split == "test" else "train"}
            if spec.get("attack_class"):
                rec["attack_class"] = spec["attack_class"]
            if spec.get("lang_col"):
                rec["lang"] = str(row[spec["lang_col"]])
            recs.append(rec)
    return recs


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    rows, counts = [], {}
    for spec in SOURCES:
        try:
            r = normalize.to_rows(records_for(spec), spec["source"], spec["channel"], default_attack_class=spec.get("default_attack_class"))
        except Exception as e:  # skip, never fail the whole run
            log.warning("SKIP %s (%s): %s", spec["source"], spec["id"], e)
            continue
        counts[spec["source"]] = len(r)
        log.info("%s: %d rows", spec["source"], len(r))
        rows.extend(r)
    rows = normalize.assign_splits(rows)  # stratified per source, deduped, leak-free
    counts = {k: sum(r["source"] == k for r in rows) for k in counts}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows, columns=normalize.COLUMNS).to_csv(OUT, index=False, encoding="utf-8")
    log.info("wrote %d rows -> %s; per-source: %s", len(rows), OUT, counts)


if __name__ == "__main__":
    main()
