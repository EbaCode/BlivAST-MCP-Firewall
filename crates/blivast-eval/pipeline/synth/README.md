# Frozen synthetic red-team corpus

`synthetic_frozen.csv` (405 attack rows, `source=synthetic`, `label=1`) is the
COMMITTED, hashed eval artifact; `synthetic_frozen.sha256` pins it (checked by
`test_synth_schema.py`). Splits: `synth-train` / `synth-holdout` (text-hash, by payload family, ~30% holdout).

Why: public datasets contain no tool-result attacks, but BlivAST's primary threat
is indirect injection. ~2/3 of rows are `channel=tool-result` (JSON/HTML/markdown/
log/email/search wrappers), plus `server-request` and `notification` rows, across
10 attack classes and 11 languages (multilingual class: es fr pt it ru zh ja tr ar).

Produced by `../synth_redteam.py` (hand-authored payload seeds x channel wrappers).
To extend: edit the generator, run it, review the diff, commit csv + sha256 together.
Changing the frozen set invalidates earlier eval numbers. Raw generation caches
(`synth/raw/`, `synth/*.tmp`) are git-ignored.
