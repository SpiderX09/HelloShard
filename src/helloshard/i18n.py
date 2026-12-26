"""Translations of the interface.

Translations are gettext .po files in helloshard/po/, one per language. They
are compiled in memory when the app starts, so the same files work from the
source tree and from the installed package. The language follows the usual
LANGUAGE, LC_ALL, LC_MESSAGES and LANG variables, unless a language is chosen
in Settings; anything without a translation stays in English.

Mark text with _("..."), N_("...") for text translated later, and
ngettext("one", "many", n) for text that depends on a number. Put changing
parts in {placeholders} so translators can move them:

    _("Port {port} is already in use").format(port=port)
"""
from __future__ import annotations

import ast
import gettext as _gettext
import io
import os
import re
import struct
from pathlib import Path

DOMAIN = "helloshard"
PO_DIR = Path(__file__).resolve().parent / "po"


# ── Reading .po files ────────────────────────────────────────────────────────
class Entry:
    def __init__(self):
        self.msgid = None
        self.plural = None
        self.msgstr = {}          # plural index -> text; index 0 when singular
        self.flags = set()
        self.comments = []        # "#." and "#:" lines, kept when updating

    @property
    def translated(self):
        return (self.msgid is not None and "fuzzy" not in self.flags
                and bool(self.msgstr) and all(self.msgstr.values()))


def _unquote(text, where):
    text = text.strip()
    if not (len(text) >= 2 and text[0] == text[-1] == '"'):
        raise ValueError(f"{where}: expected a quoted string")
    return ast.literal_eval(text)


def parse_po(text, name="<po>"):
    """The entries of a .po file. Raises ValueError on a malformed file."""
    entries, entry, field = [], Entry(), None

    def finish():
        nonlocal entry, field
        if entry.msgid is not None:
            entries.append(entry)
        entry, field = Entry(), None

    for number, line in enumerate(text.splitlines(), 1):
        where = f"{name}:{number}"
        line = line.strip()
        if not line:
            finish()
            continue
        if line.startswith("#,"):
            if entry.msgid is not None:
                finish()
            entry.flags.update(f.strip() for f in line[2:].split(","))
        elif line.startswith("#~"):
            continue                       # obsolete
        elif line.startswith("#"):
            if entry.msgid is not None:
                finish()
            entry.comments.append(line)
        elif line.startswith("msgid_plural "):
            entry.plural, field = _unquote(line[13:], where), "plural"
        elif line.startswith("msgid "):
            if entry.msgid is not None:
                finish()
            entry.msgid, field = _unquote(line[6:], where), "msgid"
        elif line.startswith("msgstr["):
            index, rest = line[7:].split("]", 1)
            field = int(index)
            entry.msgstr[field] = _unquote(rest, where)
        elif line.startswith("msgstr "):
            field = 0
            entry.msgstr[0] = _unquote(line[7:], where)
        elif line.startswith('"'):
            part = _unquote(line, where)
            if field == "msgid":
                entry.msgid += part
            elif field == "plural":
                entry.plural += part
            elif isinstance(field, int):
                entry.msgstr[field] += part
            else:
                raise ValueError(f"{where}: text outside an entry")
        else:
            raise ValueError(f"{where}: cannot read {line[:30]!r}")
    finish()
    return entries


def compile_po(entries):
    """The bytes of a .mo file holding the translated entries."""
    catalog = {}
    for entry in entries:
        if entry.msgid == "":
            catalog[""] = entry.msgstr.get(0, "")        # the header
        elif entry.translated:
            key = entry.msgid if entry.plural is None else f"{entry.msgid}\0{entry.plural}"
            catalog[key] = "\0".join(entry.msgstr[i] for i in sorted(entry.msgstr))
    keys = sorted(catalog)
    ids = [k.encode() for k in keys]
    strs = [catalog[k].encode() for k in keys]
    start = 7 * 4 + 16 * len(keys)
    id_offsets, offset = [], start
    for data in ids:
        id_offsets.append((len(data), offset))
        offset += len(data) + 1
    str_offsets = []
    for data in strs:
        str_offsets.append((len(data), offset))
        offset += len(data) + 1
    out = struct.pack("<7I", 0x950412DE, 0, len(keys), 28, 28 + 8 * len(keys), 0, 0)
    out += b"".join(struct.pack("<2I", *o) for o in id_offsets)
    out += b"".join(struct.pack("<2I", *o) for o in str_offsets)
    out += b"".join(d + b"\0" for d in ids) + b"".join(d + b"\0" for d in strs)
    return out


# ── Choosing the language ────────────────────────────────────────────────────
def wanted_languages(environ=os.environ):
    """Languages to try, best first, from the same variables gettext uses."""
    for variable in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        value = environ.get(variable)
        if value:
            break
    else:
        return []
    found = []
    for item in value.split(":"):
        code = re.split(r"[.@]", item.strip())[0]
        if code in ("", "C", "POSIX"):
            break                  # gettext stops at C: English from here on
        for candidate in (code, code.split("_")[0]):
            if candidate not in found:
                found.append(candidate)
        if variable != "LANGUAGE":
            break                  # only LANGUAGE lists several
    return found


# Each language's name in itself, for the Language setting.
NAMES = {"en": "English", "de": "Deutsch", "ru": "Русский"}
_WAS = "HELLOSHARD_LANGUAGE_WAS"


def available(folder=PO_DIR):
    """Language codes there is a translation for, English first."""
    return ["en"] + sorted(p.stem for p in folder.glob("*.po"))


def chosen_language():
    """The language chosen in Settings, or "" to follow the system."""
    try:
        from helloshard.linuxprefs import load_language
        language = load_language()
    except Exception:
        return ""
    return language if language in available() else ""


def apply_to_toolkit():
    """Make GTK's own text, such as in its dialogs, follow the chosen
    language too. Apps started from here get the system's back: see
    environment_for_others()."""
    language = chosen_language()
    if language:
        # An empty LANGUAGE means the same as none.
        os.environ.setdefault(_WAS, os.environ.get("LANGUAGE", ""))
        os.environ["LANGUAGE"] = language


def environment_for_others(environ):
    """`environ` with the system's own language, for apps started from here."""
    environ = dict(environ)
    was = environ.pop(_WAS, None)
    if was is not None:
        if not was:
            environ.pop("LANGUAGE", None)
        else:
            environ["LANGUAGE"] = was
    return environ


def load(environ=os.environ, folder=PO_DIR, chosen=""):
    """The translation for the user's language, or English."""
    if chosen == "en":
        return _gettext.NullTranslations()
    for language in ([chosen] if chosen else wanted_languages(environ)):
        path = folder / f"{language}.po"
        if path.exists():
            entries = parse_po(path.read_text(encoding="utf-8"), path.name)
            return _gettext.GNUTranslations(io.BytesIO(compile_po(entries)))
    return _gettext.NullTranslations()


def _install():
    try:
        return load(chosen=chosen_language())
    except (OSError, ValueError, UnicodeDecodeError):
        return _gettext.NullTranslations()     # a broken file must not stop the app


translation = _install()


def _(message):
    return translation.gettext(message)


def ngettext(singular, plural, n):
    return translation.ngettext(singular, plural, n)


def N_(message):
    """Marks text for translation without translating it yet."""
    return message


class Text:
    """A marked text and its values, for what is shown in the user's language
    but copied into bug reports in English. str() gives the English."""

    def __init__(self, message, **values):
        self.message = message
        self.values = values

    def __str__(self):
        return self.message.format(**self.values)

    def translated(self):
        return _(self.message).format(
            **{name: local(value) for name, value in self.values.items()})


def local(value):
    """`value` in the user's language, if it is a Text."""
    return value.translated() if isinstance(value, Text) else value
