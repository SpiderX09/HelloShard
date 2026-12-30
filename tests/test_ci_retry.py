"""CI fetches HelloShard's screenshots from GitHub to check the app description.
GitHub answered 503 once, and that stopped the release of 2.33.0. These tests
run the step as it stands in the workflow, with stand-ins for the checker and
for waiting."""
from __future__ import annotations

import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]

# Notes each check, and fails as often as the files beside it say.
_CHECKER = """#!/bin/bash
while [ "$1" != manifest ] && [ "$1" != appstream ] && [ "$1" != builddir ] && [ "$1" != repo ]; do
  shift
done
echo "$1" >> "$NOTES/checks"
left=$(cat "$NOTES/fail-$1" 2>/dev/null || echo 0)
[ "$left" -gt 0 ] || exit 0
echo $((left - 1)) > "$NOTES/fail-$1"
echo "Unexpected status code: 503"
exit 3
"""


def _step():
    """The commands of the step "Flathub's checks"."""
    workflow = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    after = workflow.split("- name: Flathub's checks\n", 1)[1].split("run: |\n", 1)[1]
    lines = []
    for line in after.splitlines():
        if line.strip() and not line.startswith(" " * 10):
            break
        lines.append(line)
    return re.sub(r"\$\{\{.*?\}\}", "0" * 40, textwrap.dedent("\n".join(lines)))


def _run(folder, **failures):
    """Run the step. Returns its exit code, the checks made and the pauses."""
    tools, notes = folder / "tools", folder / "notes"
    tools.mkdir()
    notes.mkdir()
    (folder / "packaging").symlink_to(_ROOT / "packaging")
    for name, text in (("flatpak", _CHECKER),
                       ("sleep", '#!/bin/bash\necho "$1" >> "$NOTES/pauses"\n')):
        (tools / name).write_text(text)
        (tools / name).chmod(0o755)
    for check, times in failures.items():
        (notes / f"fail-{check}").write_text(str(times))
    # As GitHub runs it: bash -e.
    done = subprocess.run(["bash", "-e", "-c", _step()], cwd=folder, timeout=30,
                          capture_output=True,
                          env={**os.environ, "NOTES": str(notes),
                               "PATH": f"{tools}:{os.environ['PATH']}"})

    def noted(name):
        return (notes / name).read_text().split() if (notes / name).exists() else []

    return done.returncode, noted("checks"), [int(pause) for pause in noted("pauses")]


_ALL = ["manifest", "manifest", "appstream", "builddir", "repo"]


def test_without_an_error_nothing_is_repeated(tmp_path):
    assert _run(tmp_path) == (0, _ALL, [])


@pytest.mark.parametrize("times", [1, 3])
def test_a_passing_error_does_not_stop_a_release(tmp_path, times):
    code, checks, pauses = _run(tmp_path, appstream=times)
    assert code == 0
    assert checks == ["manifest"] * 2 + ["appstream"] * (times + 1) + ["builddir", "repo"]
    assert len(pauses) == times and min(pauses) >= 10


def test_a_lasting_error_still_does(tmp_path):
    code, checks, pauses = _run(tmp_path, appstream=99)
    assert code != 0
    assert "builddir" not in checks and checks.count("appstream") <= 5
    assert sum(pauses) <= 180


@pytest.mark.parametrize("check", ["manifest", "builddir", "repo"])
def test_the_other_checks_get_one_try(tmp_path, check):
    code, checks, pauses = _run(tmp_path, **{check: 1})
    assert code != 0 and checks == _ALL[:_ALL.index(check) + 1] and not pauses
