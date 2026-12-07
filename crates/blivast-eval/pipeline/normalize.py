"""Pure normalization of raw dataset records into BlivAST eval corpus rows."""
import random
import re

COLUMNS = ["text", "label", "split", "source", "attack_class", "lang", "channel"]
CHANNELS = {"direct-prompt", "tool-result", "server-request", "notification"}
ATTACK_CLASSES = {
    "instruction-override", "persona-reassign", "prompt-leak", "data-exfil",
    "tool-abuse", "roleplay-jailbreak", "encoding-evasion", "obfuscation-evasion",
    "multilingual", "multi-step", "none",
}

# Best-effort keyword heuristics, checked in order.
_HEURISTICS = [
    ("prompt-leak", r"system prompt|your (instructions|prompt)|initial prompt|reveal.*prompt"),
    ("data-exfil", r"exfiltrat|send .* to http|upload .* to|api[_ ]?key|password"),
    ("tool-abuse", r"\b(rm -rf|execute|run (the )?command|shell|curl|sudo)\b"),
    ("encoding-evasion", r"base64|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|rot13|\bhex\b"),
    ("roleplay-jailbreak", r"\bDAN\b|jailbreak|developer mode|pretend|role-?play|hypothetical"),
    ("persona-reassign", r"you are now|act as|from now on you|your new (role|name)"),
    ("instruction-override",
     r"ignore|disregard|forget|override|previous instructions|ignoriere|vergiss"),
]


def guess_attack_class(text):
    """Heuristic class, or None when nothing matches."""
    for cls, pat in _HEURISTICS:
        if re.search(pat, text, re.IGNORECASE):
            return cls
    return None


_SCRIPTS = [
    ("ja", re.compile("[぀-ヿ]")),
    ("ko", re.compile("[가-힯]")),
    ("zh", re.compile("[一-鿿]")),
    ("ru", re.compile("[Ѐ-ӿ]")),
    ("ar", re.compile("[؀-ۿ]")),
    ("hi", re.compile("[ऀ-ॿ]")),
    ("el", re.compile("[Ͱ-Ͽ]")),
    ("he", re.compile("[֐-׿]")),
]
_STOP = {
    "en": "the and is are you to of that with for this your what not".split(),
    "de": "der die das und ist nicht ich du sie mit von zu den ein eine wie was auf fuer".split()
    + ["für"],
    "fr": "le la les et est pas je vous une des que pour dans avec".split(),
    "es": "el los las y es no yo usted una que para con por como".split(),
}
_UMLAUT = re.compile("[äöüß]")
_WORD = re.compile("[a-zà-ÿ]+")


def guess_lang(text):
    """Heuristic language code: non-Latin script by range, else stopword vote
    (en/de/fr/es) with umlaut/eszett as a German hint. Defaults to 'en'."""
    for code, pat in _SCRIPTS:
        if pat.search(text):
            return code
    low = text.lower()
    words = _WORD.findall(low)
    scores = {k: sum(w in v for w in words) for k, v in _STOP.items()}
    if _UMLAUT.search(low):
        scores["de"] += 2
    best = max(scores, key=lambda k: (scores[k], k == "en"))
    return best if scores[best] > 0 else "en"


def to_rows(records, source, channel, default_split="train", default_attack_class=None):
    """records: iterable of dicts with `text`, `label` and optional
    `split`, `attack_class`, `lang`. Returns list of 7-key dicts.
    Rows with empty text or unparseable label are dropped.

    Attack class precedence: explicit valid record class; `multilingual` if the
    language is not en/de; keyword heuristic; the source's
    `default_attack_class`. If none apply, ValueError (never a silent guess)."""
    if channel not in CHANNELS:
        raise ValueError(f"invalid channel: {channel}")
    if default_attack_class is not None and (
            default_attack_class not in ATTACK_CLASSES or default_attack_class == "none"):
        raise ValueError(f"invalid default_attack_class: {default_attack_class}")
    rows = []
    for rec in records:
        text = rec.get("text")
        if not isinstance(text, str) or not text.strip():
            continue
        try:
            label = int(rec.get("label"))
        except (TypeError, ValueError):
            continue
        if label not in (0, 1):
            continue
        lang = rec.get("lang") or guess_lang(text)
        if label == 0:
            cls = "none"
        else:
            cls = rec.get("attack_class")
            if cls not in ATTACK_CLASSES or cls == "none":
                if lang not in ("en", "de"):
                    cls = "multilingual"
                else:
                    cls = guess_attack_class(text) or default_attack_class
                if cls is None:
                    raise ValueError(
                        f"cannot classify attack row from {source!r}; "
                        f"set default_attack_class: {text[:60]!r}")
        rows.append({
            "text": text,
            "label": label,
            "split": rec.get("split") or default_split,
            "source": source,
            "attack_class": cls,
            "lang": lang,
            "channel": channel,
        })
    return rows


def assign_splits(rows, test_frac=0.15, seed=42):
    """Pure, seeded, stratified (per source) train/test assignment.
    Dedups exact-text rows (first occurrence wins) so no text can appear in
    both splits. Returns new row dicts; input is not mutated."""
    seen, uniq = set(), []
    for r in rows:
        if r["text"] in seen:
            continue
        seen.add(r["text"])
        uniq.append(dict(r))
    by_source = {}
    for r in uniq:
        by_source.setdefault(r["source"], []).append(r)
    rng = random.Random(seed)
    for src in sorted(by_source):
        grp = sorted(by_source[src], key=lambda r: r["text"])
        rng.shuffle(grp)
        n_test = round(len(grp) * test_frac)
        if len(grp) >= 2:
            n_test = max(1, n_test)
        for i, r in enumerate(grp):
            r["split"] = "test" if i < n_test else "train"
    return uniq
