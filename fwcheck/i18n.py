"""Tiny i18n helper: JSON string tables, English is the base language."""

import json
import os

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "i18n")
_cache = {}


def load(lang):
    if lang in _cache:
        return _cache[lang]
    path = os.path.join(_DIR, f"{lang}.json")
    if not os.path.exists(path):
        if "en" in _cache:
            return _cache["en"]
        lang, path = "en", os.path.join(_DIR, "en.json")
    with open(path, encoding="utf-8") as fh:
        _cache[lang] = json.load(fh)
    return _cache[lang]


def text(lang, key, **kw):
    table = load(lang)
    fallback = load("en")
    s = table.get(key, fallback.get(key, key))
    return s.format(**kw) if kw else s
