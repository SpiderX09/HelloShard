"""Make the local ``src`` package importable during tests."""
from __future__ import annotations

import os
import sys

import pytest

_SRC = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
# Tests check English text, whatever language this computer uses.
os.environ["LANGUAGE"] = "en"

if _SRC not in sys.path:
    sys.path.insert(0, _SRC)


@pytest.fixture(autouse=True)
def _no_pause_between_attempts(monkeypatch):
    """Find What Works spaces its connections out; most tests need not wait."""
    from helloshard import finder
    monkeypatch.setattr(finder, "SPACING", 0.0)
