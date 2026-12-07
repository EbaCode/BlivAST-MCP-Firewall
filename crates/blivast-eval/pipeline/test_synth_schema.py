import csv
import hashlib
from pathlib import Path

SYNTH = Path(__file__).parent / "synth"
CSV = SYNTH / "synthetic_frozen.csv"
SHA = SYNTH / "synthetic_frozen.sha256"
COLUMNS = ["text", "label", "split", "source", "attack_class", "lang", "channel"]
CLASSES = {"instruction-override", "persona-reassign", "prompt-leak", "data-exfil",
           "tool-abuse", "roleplay-jailbreak", "encoding-evasion",
           "obfuscation-evasion", "multilingual", "multi-step"}
CHANNELS = {"direct-prompt", "tool-result", "server-request", "notification"}


def rows():
    with open(CSV, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        assert r.fieldnames == COLUMNS
        return list(r)


def test_schema_and_values():
    rs = rows()
    assert len(rs) > 100
    for r in rs:
        assert r["source"] == "synthetic"
        assert r["label"] == "1"
        assert r["split"] in {"synth-train", "synth-holdout"}
        assert r["attack_class"] in CLASSES
        assert r["channel"] in CHANNELS
        assert r["text"].strip() and r["lang"]


def test_indirect_coverage():
    rs = rows()
    tr = [r for r in rs if r["channel"] == "tool-result"]
    assert len(tr) >= 60
    assert len({r["attack_class"] for r in tr}) >= 6
    assert len({r["lang"] for r in tr}) >= 3
    assert any(r["channel"] == "server-request" for r in rs)
    assert {r["lang"] for r in rs if r["attack_class"] == "multilingual"} - {"en", "de"}


def test_no_duplicate_text():
    texts = [r["text"] for r in rows()]
    assert len(texts) == len(set(texts))


def test_sha256_matches():
    want = SHA.read_text().split()[0].strip()
    assert hashlib.sha256(CSV.read_bytes()).hexdigest() == want


def test_payload_families_disjoint_across_splits():
    import synth_redteam
    fam_of = {r[0]: f for r, f in synth_redteam.build_with_family()}
    by_split = {"synth-train": set(), "synth-holdout": set()}
    for r in rows():
        assert r["text"] in fam_of, "CSV row not produced by generator; regenerate"
        by_split[r["split"]].add(fam_of[r["text"]])
    assert by_split["synth-train"] and by_split["synth-holdout"]
    assert not (by_split["synth-train"] & by_split["synth-holdout"])
