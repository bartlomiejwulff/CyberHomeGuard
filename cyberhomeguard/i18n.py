"""Translations for English, German and Polish.

Texts that are stored (alert messages, notes, the audit log) are saved as {"k": key, "p": params}
and rendered in the reader's language, so switching the language also changes old entries.
"""
import json
import os
import string

LANGS = ("en", "de", "pl")
DEFAULT = "en"
_DIR = os.path.join(os.path.dirname(__file__), "i18n")
_catalogs = {}


def pick(lang):
    lang = (lang or "").split("-")[0].lower()
    return lang if lang in LANGS else DEFAULT


def catalog(lang):
    lang = pick(lang)
    if lang not in _catalogs:
        with open(os.path.join(_DIR, f"{lang}.json"), encoding="utf-8") as f:
            _catalogs[lang] = json.load(f)
    return _catalogs[lang]


def number(value, lang, digits=0):
    text = f"{value:,.{digits}f}"
    if pick(lang) == "en":
        return text
    return text.replace(",", "\0").replace(".", ",").replace("\0", "." if pick(lang) == "de" else "\u00a0")


def human_bytes(n, lang):
    n = n or 0
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            digits = 0 if unit in ("B", "KB") or n >= 100 else 1
            return f"{number(n, lang, digits)} {unit}"
        n /= 1000


class _Formatter(string.Formatter):
    def __init__(self, lang):
        super().__init__()
        self.lang = lang

    def get_value(self, key, args, kwargs):
        return kwargs.get(key, "")

    def format_field(self, value, spec):
        if spec == "bytes":
            return human_bytes(value, self.lang)
        if spec == "n":
            return number(value or 0, self.lang)
        return super().format_field(_plain(value, self.lang), spec)


def label(value, lang):
    """Findings from the content analysis: "~key|arg|arg" -> label.<key> with {a0}, {a1}; anything else as it is."""
    if not isinstance(value, str) or not value.startswith("~"):
        return value
    key, *args = value[1:].split("|")
    return t(lang, "label." + key, **{f"a{i}": label(a, lang) for i, a in enumerate(args)})


def _plain(value, lang):
    if isinstance(value, str) and value.startswith("~"):
        return label(value, lang)
    if isinstance(value, dict) and "k" in value:
        return t(lang, value["k"], **value.get("p", {}))
    if isinstance(value, (list, tuple)):
        return ", ".join(str(_plain(v, lang)) for v in value)
    return "" if value is None else value


def t(lang, key, **params):
    text = catalog(lang).get(key)
    if text is None:
        text = catalog(DEFAULT).get(key, key)
    try:
        return _Formatter(pick(lang)).vformat(text, (), params)
    except (ValueError, IndexError):
        return text


def ref(key, **params):
    """A message to be rendered later, as a value (can be nested into other messages)."""
    return {"k": key, "p": params}


def msg(key, **params):
    """A message to be stored in the database."""
    return json.dumps(ref(key, **params), ensure_ascii=False)


def render(stored, lang):
    """Turns a stored message into text. Plain text (e.g. from before the translation) stays as it is."""
    if not stored:
        return ""
    if stored.startswith('{"k"'):
        try:
            data = json.loads(stored)
            return t(lang, data["k"], **data.get("p", {}))
        except (ValueError, KeyError, TypeError):
            pass
    return stored
