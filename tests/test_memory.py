"""Freed memory must leave the process instead of piling up in the C library.

Each connection has threads of its own. The C library gives threads pools of
memory, up to eight for each processor core, and freed memory stays in them.
In 61 hours of use that came to more than 100 MB. The tests ask the C library
itself, in a process of their own.
"""
from __future__ import annotations

import os
import platform
import subprocess
import sys
from pathlib import Path

import pytest

_SRC = str(Path(__file__).resolve().parents[1] / "src")

pytestmark = pytest.mark.skipif(platform.libc_ver()[0] != "glibc",
                                reason="other C libraries keep memory in other ways")

# Stands in for the window: opens as many threads at once as a busy browser
# causes, and prints how many pools the C library has made for them.
_BUSY_APP = """
import ctypes, sys, threading, types
from pathlib import Path

class App:
    def __init__(self, **_options):
        pass
    def run(self, _argv):
        together = threading.Barrier(40)
        def connection():
            held = bytes(32768)
            together.wait(10)
        threads = [threading.Thread(target=connection) for _ in range(40)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        libc = ctypes.CDLL(None)
        libc.fopen.restype = ctypes.c_void_p
        report = ctypes.c_void_p(libc.fopen(sys.argv[1].encode(), b"w"))
        libc.malloc_info(0, report)
        libc.fclose(report)
        print(Path(sys.argv[1]).read_text().count("<heap nr="))
        return 0

sys.modules["helloshard.ui"] = types.SimpleNamespace(HelloShardApp=App)
from helloshard.app import main
raise SystemExit(main([]))
"""

# Frees 60 MB of small blocks below one that stays, as a connection that goes on
# does. Without help, none of it leaves the process.
_FREED = """
from pathlib import Path
from helloshard import memory

def in_ram():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("RssAnon:"):
            return int(line.split()[1]) // 1024

blocks = [bytes([1]) * 3000 for _ in range(20000)]
stays = blocks[-1]
del blocks
before = in_ram()
memory.give_back()
print(before - in_ram())
"""


def _number_from(code, tmp_path):
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(("MALLOC_", "GLIBC_TUNABLES"))}
    env.update(PYTHONPATH=_SRC, XDG_STATE_HOME=str(tmp_path), XDG_CONFIG_HOME=str(tmp_path))
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path / "report.xml")], env=env,
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return int(done.stdout)


def test_the_app_keeps_its_threads_to_two_pools(tmp_path):
    assert _number_from(_BUSY_APP, tmp_path) <= 2


def test_freed_memory_goes_back_to_the_system(tmp_path):
    assert _number_from(_FREED, tmp_path) > 40


def test_another_c_library_is_left_alone(monkeypatch):
    from helloshard import memory
    monkeypatch.setattr(memory, "_libc", object())      # has neither function
    memory.limit_pools()
    memory.give_back()
