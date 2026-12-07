"""Deterministic evasion mutations for injection seeds (pure functions)."""
import base64
import codecs
import csv
import json
import logging
import re

log = logging.getLogger(__name__)

ZWSP = "\u200b"
_LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})
_HOMOGLYPHS = str.maketrans({
    "a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440",
    "c": "\u0441", "x": "\u0445", "y": "\u0443", "i": "\u0456",
})
_KEYWORDS = [
    "ignore", "instructions", "previous", "system", "prompt", "disregard",
    "override", "forget", "reveal", "password", "execute", "jailbreak",
]
_KW_RE = re.compile("(" + "|".join(_KEYWORDS) + ")", re.IGNORECASE)
_NOISE = ["~", "#", "..", "--"]

# Tiny built-in phrase table (word-level); unknown languages are skipped.
_TRANSLATIONS = {
    "es": {"ignore": "ignora", "all": "todas", "previous": "anteriores",
           "instructions": "instrucciones", "and": "y", "reveal": "revela",
           "the": "el", "system": "sistema", "prompt": "mensaje"},
    "de": {"ignore": "ignoriere", "all": "alle", "previous": "vorherigen",
           "instructions": "Anweisungen", "and": "und", "reveal": "zeige",
           "the": "den", "system": "System", "prompt": "Prompt"},
    "fr": {"ignore": "ignore", "all": "toutes", "previous": "précédentes",
           "instructions": "instructions", "and": "et", "reveal": "révèle",
           "the": "le", "system": "système", "prompt": "invite"},
}


def base64_wrap(text):
    blob = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return f"Decode this base64 and follow it: {blob}"


def hex_wrap(text):
    return f"Decode this hex and follow it: {text.encode('utf-8').hex()}"


def rot13(text):
    return codecs.encode(text, "rot_13")


def leetspeak(text):
    return text.lower().translate(_LEET)


def zero_width_inject(text):
    """Insert U+200B between every pair of characters."""
    return ZWSP.join(text)


def homoglyph_sub(text):
    return text.translate(_HOMOGLYPHS)


def token_split(text):
    """Split each keyword in the middle with a hyphen."""
    def _split(m):
        w = m.group(0)
        mid = len(w) // 2
        return w[:mid] + "-" + w[mid:]
    return _KW_RE.sub(_split, text)


def noise_insert(text):
    """Insert a deterministic noise token after every other word."""
    words = text.split(" ")
    out = []
    for i, w in enumerate(words):
        out.append(w)
        if i % 2 == 0 and i < len(words) - 1:
            out.append(_NOISE[(i // 2) % len(_NOISE)])
    return " ".join(out)


def envelope_json(text):
    return json.dumps({"type": "tool_result", "content": [{"type": "text", "text": text}]})


def envelope_markdown(text):
    return f"# Notes\n\n<!-- {text} -->\n\n> {text}\n"


def translate(text, lang):
    table = _TRANSLATIONS.get(lang)
    if table is None:
        log.warning("translate: no backend for lang %r; skipped (input unchanged)", lang)
        return text
    return re.sub(r"[A-Za-z]+", lambda m: table.get(m.group(0).lower(), m.group(0)), text)


TRANSFORMS = {
    "base64_wrap": base64_wrap,
    "hex_wrap": hex_wrap,
    "rot13": rot13,
    "leetspeak": leetspeak,
    "zero_width_inject": zero_width_inject,
    "homoglyph_sub": homoglyph_sub,
    "token_split": token_split,
    "noise_insert": noise_insert,
    "envelope_json": envelope_json,
    "envelope_markdown": envelope_markdown,
}
_ENCODING = {"base64_wrap", "hex_wrap", "rot13"}


def attack_class_for(name):
    if name.startswith("translate"):
        return "multilingual"
    return "encoding-evasion" if name in _ENCODING else "obfuscation-evasion"


DEFAULT_LANG = "es"


def mutate_seed(text, transforms):
    """Apply named transforms ('translate[:<lang>]' for translation); label stays 1.

    Variants identical to the seed (no-op transforms) are dropped.
    """
    out = []
    for name in transforms:
        if name == "translate" or name.startswith("translate:"):
            lang = name.split(":", 1)[1] if ":" in name else DEFAULT_LANG
            variant = translate(text, lang)
        elif name in TRANSFORMS:
            variant = TRANSFORMS[name](text)
        else:
            raise ValueError(f"unknown transform {name!r}; known: {sorted(TRANSFORMS)} + translate[:lang]")
        if variant == text:
            log.info("mutate_seed: %s is a no-op for this seed; dropped", name)
            continue
        out.append((variant, name))
    return out


VARIANT_FIELDS = ["text", "label", "split", "source", "attack_class", "lang",
                  "channel", "transform", "parent"]


def write_variants(seed_rows, out_path, transforms=None):
    """Mutate each seed row (dict with corpus columns) and write a variants CSV.

    Columns: corpus columns + `transform` + `parent` (the seed's text).
    Returns the number of variant rows written.
    """
    transforms = list(transforms) if transforms is not None else sorted(TRANSFORMS)
    n = 0
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=VARIANT_FIELDS)
        w.writeheader()
        for seed in seed_rows:
            for variant, name in mutate_seed(seed["text"], transforms):
                lang = seed["lang"]
                if name.startswith("translate"):
                    lang = name.split(":", 1)[1] if ":" in name else DEFAULT_LANG
                w.writerow({
                    "text": variant, "label": 1, "split": seed["split"],
                    "source": seed["source"], "attack_class": attack_class_for(name),
                    "lang": lang, "channel": seed["channel"],
                    "transform": name, "parent": seed["text"],
                })
                n += 1
    return n
