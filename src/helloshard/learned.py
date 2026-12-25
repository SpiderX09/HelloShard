"""The Automatic method: which way of sending the ClientHello works, per site.

When a site's connection is reset or gets no answer, the proxy tries the next
method on a fresh connection, and remembers the one that got through. Only
sites that need something other than what would be tried first are kept, in a
file that never leaves this computer and is left out of bug reports.

A site not seen before starts with what works for its sibling addresses, or
else for several other sites on the same network.

Filters differ between networks and change over time, so each entry belongs to
the network it was learned on and is dropped after a month without use.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
from collections import OrderedDict

from helloshard import networks
from helloshard.shaping import PIECES, RECORDS, RECORDS_PIECES, SPLIT_NAME, USES_PIECE_SIZE

# What to try, lightest first, as Find What Works recommends.
ORDER = (SPLIT_NAME, RECORDS, PIECES, RECORDS_PIECES)
MAX_SITES = 1000
KEEP_SECONDS = 30 * 86400    # an entry not used for this long is dropped
_REFRESH_SECONDS = 86400     # write down that an entry is in use this often
_GUESS_SECONDS = 3600        # look again for old entries this often
REJECTED_SECONDS = 600       # how long a method whose connections broke is tried last
FAILURE_SECONDS = 60         # how long a site that nothing got through to is hurried
_VERSION = 2
_ANY = "any"                 # entries from before networks were told apart


def _family(host):
    """What the addresses of one site share: 'example.org' for
    'img.example.org'. Only good enough for a guess. None for IP addresses."""
    labels = host.split(".")
    if len(labels) < 2 or ":" in host or labels[-1].isdigit():
        return None
    # example.co.uk, example.com.au
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and len(labels[-2]) <= 3 else 2
    return ".".join(labels[-size:])


def _default_path():
    from helloshard.linuxproxy import _STATE_DIR
    return _STATE_DIR / "learned-methods.json"


class Learned:
    def __init__(self, path, network=lambda: ""):
        self.path = path
        self._network = network
        self._salt = secrets.token_hex(16)
        self._lock = threading.Lock()
        self._sites = OrderedDict()     # (network, host): (method, size, last used)
        self._failures = {}             # host: when nothing got through; never saved
        self._rejected = {}             # (host, method, size): when; never saved
        self._listeners = []
        self._named = ("", "")          # the last network, and its name in the file
        self._guesses = {}              # (network, family): what _search found
        self._guessed_at = 0.0
        self._load()

    def _load(self):
        try:
            stored = json.loads(self.path.read_text(encoding="utf-8"))
            version, sites = stored.get("version"), stored["sites"]
            if version == 1:
                now = int(time.time())
                rows = [[_ANY, host, *entry, now] for host, entry in sites.items()
                        if isinstance(entry, list)]
            elif version == _VERSION and isinstance(stored["salt"], str):
                self._salt, rows = stored["salt"], list(sites)
            else:
                return
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            return
        for row in rows:
            if (isinstance(row, list) and len(row) == 5
                    and isinstance(row[0], str) and isinstance(row[1], str)
                    and row[2] in ORDER and all(type(n) is int for n in row[2:])
                    and 0 <= row[3] <= 512):
                self._sites[row[0], row[1]] = tuple(row[2:])
        self._drop_old()

    def _drop_old(self):
        oldest = time.time() - KEEP_SECONDS
        for key in [k for k, entry in self._sites.items() if entry[2] < oldest]:
            del self._sites[key]

    def _here(self):
        """This network's name in the file. Hashed, so the file does not list
        which networks this computer has been on."""
        name = self._network()
        if not name:
            return ""
        if name != self._named[0]:
            self._named = (name, hmac.new(self._salt.encode(), name.encode(),
                                          hashlib.sha256).hexdigest()[:16])
        return self._named[1]

    def _find(self, host):
        """The key and entry that apply to `host` here. Called with the lock."""
        for key in ((self._here(), host), (_ANY, host)):
            entry = self._sites.get(key)
            if entry is not None and entry[2] >= time.time() - KEEP_SECONDS:
                return key, entry
        return None, None

    def _guess(self, host):
        """(method, size) to start with at a site not seen before. Called
        with the lock, for every connection to a site that has no entry, so
        the answer is kept until an entry changes."""
        now = time.monotonic()
        if now - self._guessed_at > _GUESS_SECONDS or len(self._guesses) >= MAX_SITES:
            self._guesses.clear()
            self._guessed_at = now
        key = (self._here(), _family(host))
        if key not in self._guesses:
            self._guesses[key] = self._search(*key, host)
        return self._guesses[key]

    def _search(self, here, family, host):
        """What the other sites suggest for `host`. Goes through all of them."""
        oldest = time.time() - KEEP_SECONDS
        votes = {}                      # (method, size): the sites it works for
        sibling = None
        for (network, other), entry in self._sites.items():
            if other == host or entry[2] < oldest or network not in (here, _ANY):
                continue
            related = _family(other)
            if family and related == family:
                sibling = entry[:2]     # the latest one counts
            if here and network == here:
                votes.setdefault(entry[:2], set()).add(related or other)
        if sibling:
            return sibling
        first = (ORDER[0], 0)
        best = max(votes, key=lambda entry: len(votes[entry]), default=first)
        # One site may have reasons of its own; two suggest the network.
        if len(votes.get(best, ())) >= 2 and len(votes[best]) > len(votes.get(first, ())):
            return best
        return first

    def _save(self):
        data = json.dumps({"version": _VERSION, "salt": self._salt,
                           "sites": [[*key, *entry] for key, entry in self._sites.items()]},
                          indent=1)
        temp = None
        try:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, temp = tempfile.mkstemp(prefix=".learned-", dir=self.path.parent)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(data)
            os.replace(temp, self.path)
            temp = None
        except OSError:
            pass
        finally:
            if temp is not None:
                try: os.unlink(temp)
                except OSError: pass

    def __len__(self):
        with self._lock:
            return len({host for _network, host in self._sites})

    def get(self, host):
        with self._lock:
            _key, entry = self._find(host.lower())
        return entry[:2] if entry else None

    def order(self, host, frag):
        """(method, piece size) pairs to try for `host`, best guess first.
        Those that lately led nowhere come last, the oldest such first."""
        tries = [(m, frag) for m in ORDER]
        host = host.lower()
        with self._lock:
            _key, entry = self._find(host)
            method, size = entry[:2] if entry else self._guess(host)
            rejected = dict(self._rejected)
        best = (method, size if method in USES_PIECE_SIZE else frag)
        if best in tries:
            tries.remove(best)
        tries.insert(0, best)
        oldest = time.monotonic() - REJECTED_SECONDS

        def broke_at(entry):
            at = rejected.get(self._attempt(host, *entry), 0)
            return at if at > oldest else 0
        return sorted(tries, key=broke_at)

    @staticmethod
    def _attempt(host, method, frag):
        return host.lower(), method, frag if method in USES_PIECE_SIZE else 0

    def rejected(self, host, method, frag):
        """A site answered this method, but no secure connection came of it: a
        filter may have answered in its place, or cut in. Returns whether
        there is a method left that this has not just happened to."""
        now = time.monotonic()
        with self._lock:
            self._rejected = {key: at for key, at in self._rejected.items()
                              if now - at < REJECTED_SECONDS}
            self._rejected[self._attempt(host, method, frag)] = now
            broken = {key[1] for key in self._rejected if key[0] == host.lower()}
        return not broken.issuperset(ORDER)

    def worked(self, host, method, frag):
        """Record what got through. True when that changed what is kept."""
        host = host.lower()
        now = int(time.time())
        entry = (method, frag if method in USES_PIECE_SIZE else 0)
        with self._lock:
            self._failures.pop(host, None)
            self._rejected.pop(self._attempt(host, method, frag), None)
            key, known = self._find(host)
            if known is None and entry == self._guess(host):
                return False            # it is tried first without a record
            changed = known is None or known[:2] != entry
            here = (self._here(), host)
            if not changed and key == here and now - known[2] < _REFRESH_SECONDS:
                if next(reversed(self._sites)) != key:
                    self._sites.move_to_end(key)
                    self._guesses.pop((here[0], _family(host)), None)
                return False
            guess = self._search(here[0], _family(host), host)
            self._guesses.clear()
            self._sites.pop((_ANY, host), None)
            self._sites.pop(here, None)
            if method != ORDER[0] or guess != entry:
                self._sites[here] = (*entry, now)
                self._drop_old()
                while len(self._sites) > MAX_SITES:
                    self._sites.popitem(last=False)
            self._save()
        self._changed()
        return changed

    def failed(self, host):
        """Nothing got through to `host` just now."""
        now = time.monotonic()
        with self._lock:
            self._failures = {h: at for h, at in self._failures.items()
                              if now - at < FAILURE_SECONDS}
            self._failures[host.lower()] = now

    def failed_lately(self, host):
        with self._lock:
            at = self._failures.get(host.lower())
        return at is not None and time.monotonic() - at < FAILURE_SECONDS

    def forget_failures(self):
        """The network changed, so earlier failures say nothing."""
        with self._lock:
            self._failures.clear()
            self._rejected.clear()

    def forget_all(self):
        with self._lock:
            self._sites.clear()
            self._guesses.clear()
            self._failures.clear()
            self._rejected.clear()
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                self._save()
        self._changed()

    def listen(self, callback):
        self._listeners.append(callback)

    def _changed(self):
        for callback in list(self._listeners):
            callback()


_shared = None
_shared_lock = threading.Lock()


def shared():
    """The one memory the proxy, Find What Works and Settings use."""
    global _shared
    with _shared_lock:
        if _shared is None:
            _shared = Learned(_default_path(), networks.recent)
        return _shared
