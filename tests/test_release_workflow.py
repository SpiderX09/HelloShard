"""A release waits for the maintainer's approval, and a wrong signing key stops
it before anything is public. These tests run the steps of the release job as
they stand in the workflow, with stand-ins for GitHub and for the builds, and
with throwaway keys."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOWS = _ROOT / ".github" / "workflows"
_VERSION = re.search(r"^Version: (.+)$", (_ROOT / "packaging/debian/control").read_text(
    encoding="utf-8"), re.M).group(1)

_GH = '#!/bin/bash\necho "$1 $2 $3" >> "$NOTES"\n'
_BUILD_DEB = f"mkdir -p dist && echo deb > dist/helloshard-linux_{_VERSION}_all.deb\n"
_BUILD_REPO = """import pathlib, sys
out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True)
for name in ("a.deb", "Packages", "Packages.gz", "Release", "Release.gpg", "InRelease"):
    (out / name).write_text(name)
"""


def _jobs(workflow):
    """The text of each job, by name."""
    text = workflow.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", text, flags=re.M)[1:]
    return dict(zip(parts[::2], parts[1::2]))


def _steps(job):
    """The name, settings and commands of each step that runs commands."""
    for step in re.split(r"^      - ", job, flags=re.M)[1:]:
        if "        run: " not in step:
            continue
        settings, commands = step.split("        run: ", 1)
        yield (settings.splitlines()[0], settings,
               textwrap.dedent(commands.removeprefix("|\n")))


def _gpg(home, *args, **kwargs):
    return subprocess.run(["gpg", "--homedir", str(home), "--batch", "--quiet", *args],
                          check=True, capture_output=True, text=True, **kwargs).stdout


def _new_key(folder, name):
    """A throwaway key. Returns its public and its secret half."""
    home = folder / name
    home.mkdir(mode=0o700)
    try:
        _gpg(home, "--passphrase", "", "--quick-generate-key",
             f"{name} <{name}@example.invalid>", "ed25519", "sign", "never")
        return _gpg(home, "--armor", "--export"), _gpg(home, "--armor", "--export-secret-keys")
    finally:
        subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], check=False)


@pytest.fixture
def release():
    """Runs the release job with a signing key: "right", "other" or "missing".
    Returns the step that failed, if any, and what GitHub was asked to do."""
    # Not tmp_path: gpg's sockets need a short path.
    with tempfile.TemporaryDirectory(prefix="hs") as name:
        folder = Path(name)
        public, secret = _new_key(folder, "right")
        keys = {"right": secret, "other": _new_key(folder, "other")[1], "missing": ""}
        project, tools = folder / "project", folder / "tools"
        for path, text in {
                project / "packaging/debian/control": f"Version: {_VERSION}\n",
                project / "packaging/build-deb.sh": _BUILD_DEB,
                project / "packaging/apt/build-repo.py": _BUILD_REPO,
                project / "packaging/apt/index.html": "",
                project / "packaging/apt/helloshard-archive-keyring.asc": public,
                project / "CHANGELOG.md": f"## {_VERSION} — 2027-01-01\n\nNews.\n",
                project / "helloshard.flatpak": "flatpak",
                tools / "gh": _GH}.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        (tools / "gh").chmod(0o755)
        notes = folder / "notes"
        notes.touch()

        def run(key):
            failed = None
            for title, settings, commands in _steps(_jobs(_WORKFLOWS / "release.yml")["release"]):
                env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                       "TMPDIR": str(folder), "NOTES": str(notes), "GITHUB_SHA": "0" * 40,
                       "GITHUB_REPOSITORY": "owner/name", "GITHUB_REF_NAME": f"v{_VERSION}"}
                env.pop("GNUPGHOME", None)
                if "secrets.APT_SIGNING_KEY" in settings:
                    env["APT_SIGNING_KEY"] = keys[key]
                # As GitHub runs it: bash -e, and no step after one that failed.
                if subprocess.run(["bash", "-e", "-c", commands], cwd=project, env=env,
                                  timeout=60, capture_output=True).returncode:
                    failed = title
                    break
            return failed, notes.read_text(encoding="utf-8").splitlines()

        yield run


def test_only_jobs_that_wait_for_approval_get_a_secret():
    with_secrets = {name: job for path in sorted(_WORKFLOWS.glob("*.yml"))
                    for name, job in _jobs(path).items() if "secrets." in job}
    assert list(with_secrets) == ["release"]
    for job in with_secrets.values():
        assert "\n    environment: release\n" in job


def test_approval_is_asked_for_only_after_the_tests():
    assert "    needs: test\n" in _jobs(_WORKFLOWS / "release.yml")["release"]


@pytest.mark.skipif(not shutil.which("gpg"), reason="needs gpg")
def test_the_right_key_publishes_the_release_and_the_repository(release):
    failed, asked = release("right")
    assert failed is None
    created = asked.index(f"release create v{_VERSION}")
    assert created < asked.index("release upload apt")


@pytest.mark.skipif(not shutil.which("gpg"), reason="needs gpg")
@pytest.mark.parametrize("key", ["missing", "other"])
def test_without_the_right_key_nothing_is_published(release, key):
    failed, asked = release(key)
    assert "apt repository" in failed
    assert asked == []
