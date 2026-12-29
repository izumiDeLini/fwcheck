"""Tiny i18n helper: JSON string tables, English is the base language.

Tables are read with pkgutil.get_data, so they load the same from a
source checkout and from inside the single-file fwcheck.pyz zipapp
(where there is no real directory to open files from).
"""

import json
import pkgutil

_cache = {}


def _read_table(lang):
    try:
        data = pkgutil.get_data(__package__ or "fwcheck", f"i18n/{lang}.json")
    except OSError:  # FileNotFoundError, or a zip member that is missing
        return None
    return None if data is None else json.loads(data.decode("utf-8"))


def load(lang):
    if lang in _cache:
        return _cache[lang]
    table = _read_table(lang)
    if table is None:
        if "en" in _cache:
            return _cache["en"]
        lang, table = "en", _read_table("en")
    _cache[lang] = table
    return _cache[lang]


def text(lang, key, **kw):
    table = load(lang)
    fallback = load("en")
    s = table.get(key, fallback.get(key, key))
    return s.format(**kw) if kw else s
