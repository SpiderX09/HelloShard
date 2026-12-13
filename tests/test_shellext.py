"""The Quick Settings toggle: a GNOME Shell extension shipped with the deb."""
from __future__ import annotations

import gettext
import json
import re
from pathlib import Path

from helloshard import shellext

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "packaging/shell-extension" / shellext.UUID


def test_metadata_matches_the_folder_and_the_translations():
    metadata = json.loads((FOLDER / "metadata.json").read_text())
    assert metadata["uuid"] == shellext.UUID == FOLDER.name
    assert metadata["gettext-domain"] == "helloshard"
    assert {"46", "50", "51"} <= set(metadata["shell-version"])


def test_every_text_in_the_extension_is_collected_for_translation():
    script = (FOLDER / "extension.js").read_text()
    used = set(re.findall(r"_\('([^']+)'\)", script))
    assert used and used == set(shellext.TEXT)


def test_the_extension_talks_to_the_app_it_belongs_to():
    script = (FOLDER / "extension.js").read_text()
    assert "const APP_ID = 'io.github.SpiderX09.HelloShard';" in script
    assert "const ACTION = 'proxy';" in script


def test_compiled_translations_are_what_gnome_shell_reads(tmp_path):
    shellext.write_locale(tmp_path)
    for language, text in (("de", "HelloShard öffnen"), ("ru", "Открыть HelloShard")):
        mo = tmp_path / language / "LC_MESSAGES" / "helloshard.mo"
        with mo.open("rb") as handle:
            assert gettext.GNUTranslations(handle).gettext("Open HelloShard") == text
