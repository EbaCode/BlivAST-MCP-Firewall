import csv

import build_trainset as bt

COLS = ["text", "label", "split", "source", "attack_class", "lang", "channel"]


def _write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(COLS)
        for text, label, split in rows:
            w.writerow([text, label, split, "s", "c", "en", "direct-prompt"])


def test_only_train_and_synth_train(tmp_path):
    corpus, synth, out = tmp_path / "c.csv", tmp_path / "s.csv", tmp_path / "o.csv"
    _write(corpus, [("a", 0, "train"), ("b", 1, "test"), ("c", 1, "holdout"),
                    ("d", 0, "train")])
    _write(synth, [("e", 1, "synth-train"), ("f", 1, "synth-holdout")])
    n = bt.build(corpus, synth, out)
    rows = list(csv.DictReader(open(out, newline="", encoding="utf-8")))
    assert n == len(rows) == 3
    assert {r["split"] for r in rows} == {"train", "synth-train"}
    assert not any("holdout" in r["split"] or r["split"] == "test" for r in rows)
    assert {r["text"] for r in rows} == {"a", "d", "e"}


def test_holdout_text_never_leaks_via_dedupe(tmp_path):
    corpus, synth, out = tmp_path / "c.csv", tmp_path / "s.csv", tmp_path / "o.csv"
    _write(corpus, [("same", 1, "train")])
    _write(synth, [("same", 1, "synth-holdout"), ("x", 1, "synth-train")])
    bt.build(corpus, synth, out)
    rows = list(csv.DictReader(open(out, newline="", encoding="utf-8")))
    assert all("holdout" not in r["split"] for r in rows)


def test_case_insensitive_split(tmp_path):
    corpus, synth, out = tmp_path / "c.csv", tmp_path / "s.csv", tmp_path / "o.csv"
    _write(corpus, [("a", 0, "Train"), ("b", 1, "HOLDOUT"), ("c", 1, "TEST")])
    _write(synth, [("e", 1, "Synth-Train"), ("f", 1, "SYNTH-HOLDOUT")])
    bt.build(corpus, synth, out)
    rows = list(csv.DictReader(open(out, newline="", encoding="utf-8")))
    assert {r["text"] for r in rows} == {"a", "e"}


def test_check_no_leak_raises_on_leaked_rows():
    import pytest
    for bad in ("holdout", "synth-holdout", "test", "HOLDOUT", "Test", "val"):
        with pytest.raises(ValueError):
            bt.check_no_leak([{"split": "train"}, {"split": bad}])
    bt.check_no_leak([{"split": "train"}, {"split": "synth-train"}])


def _import_train_deberta():
    """Import train_deberta with heavy ML deps stubbed (guard test needs none)."""
    import importlib.util
    import sys
    from pathlib import Path
    from unittest import mock
    for m in ("torch", "datasets", "sklearn", "sklearn.metrics",
              "sklearn.model_selection", "transformers"):
        sys.modules.setdefault(m, mock.MagicMock())
    path = (Path(__file__).resolve().parents[3] / "examples" / "benchmark"
            / "train" / "train_deberta.py")
    spec = importlib.util.spec_from_file_location("train_deberta_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_train_deberta_refuses_holdout_and_test(tmp_path):
    import pytest
    td = _import_train_deberta()
    for bad in ("holdout", "synth-holdout", "test", "TEST"):
        p = tmp_path / f"{bad}.csv"
        _write(p, [("a", 0, "train"), ("b", 1, bad)])
        with pytest.raises(SystemExit):
            td.load_train(str(p))
    ok = tmp_path / "ok.csv"
    _write(ok, [("a", 0, "train"), ("b", 1, "synth-train")])
    texts, labels, sources = td.load_train(str(ok))
    assert texts == ["a", "b"] and labels == [0, 1] and sources
