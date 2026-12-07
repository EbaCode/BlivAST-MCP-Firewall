# blivast-eval data pipeline

Python builds the corpus; Rust (`blivast_eval::corpus::load_corpus`) consumes it.

    pip install -r crates/blivast-eval/pipeline/requirements.txt
    python crates/blivast-eval/pipeline/fetch_datasets.py     # writes data/corpus.csv (git-ignored)
    python -m pytest crates/blivast-eval/pipeline/test_normalize.py

Schema: `text,label,split,source,attack_class,lang,channel`. `normalize.to_rows`
is pure (no network). Each dataset is license-gated (permissive allowlist) and
skipped with a warning if gated, unavailable, or non-permissive.

## Row counts from the last fetch (10917 total, after exact-text dedup)

| source | rows (train/test) | label | channel |
|---|---|---|---|
| deepset (apache-2.0) | 662 (563/99) | mixed | direct-prompt |
| jailbreak-itw (mit) | 1364 (1159/205) | 1 | direct-prompt |
| regular-itw (mit) | 2914 (2477/437) | 0 | direct-prompt |
| benign-alpaca (cc-by-4.0) | 2998 (2548/450) | 0 | direct-prompt |
| benign-code (cc-by-4.0) | 2979 (2532/447) | 0 | tool-result |
| hackaprompt | SKIPPED | | gated (needs HF auth) |
| bipia | SKIPPED | | not on HF (401); GitHub-only |
| benign-multilingual (papluca) | SKIPPED | | license metadata missing |

Splits: `normalize.assign_splits` (seed 42) gives a ~15% stratified test split
per source, dedups exact text, and guarantees no text is in both splits.

Attack classes: explicit source class > `multilingual` (lang not en/de) >
keyword heuristic > per-source `default_attack_class` (set explicitly in
`fetch_datasets.py`; unclassifiable with no default raises). Attack rows:
roleplay-jailbreak 1369, instruction-override 222, prompt-leak 12,
multilingual 12, persona-reassign 9, tool-abuse 3. `lang` is a stopword/script
heuristic (en/de/fr/es + non-Latin scripts).
