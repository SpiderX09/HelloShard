"""Keep freed memory from piling up in the C library.

glibc gives threads pools of memory of their own, up to eight for each processor
core, and keeps what is freed in them. HelloShard has new threads for every
connection, so after days of use many pools held memory that nobody used.
Python code runs one thread at a time anyway: two pools are plenty.
"""
from __future__ import annotations

import ctypes

GIVE_BACK_SECONDS = 5 * 60
_POOLS = 2
_M_ARENA_MAX = -8       # from malloc.h

_libc = ctypes.CDLL(None)


def limit_pools():
    """Call this before the first thread starts: pools that exist stay."""
    if hasattr(_libc, "mallopt"):
        _libc.mallopt(_M_ARENA_MAX, _POOLS)


def give_back():
    """Return freed memory to the system. Takes a few milliseconds."""
    if hasattr(_libc, "malloc_trim"):
        _libc.malloc_trim(0)
