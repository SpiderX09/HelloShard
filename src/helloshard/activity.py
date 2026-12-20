"""Bounded handoff from proxy workers to the Activity list."""
from collections import deque
from threading import Lock

LOG_MAX_ENTRIES = 2000


class ActivityBuffer:
    """Store consecutive equal events as one run, without waiting for UI space."""

    def __init__(self):
        self._runs = deque()
        self._omitted = 0
        self._lock = Lock()

    def put(self, event):
        with self._lock:
            if self._runs and self._runs[-1][0] == event:
                _, count = self._runs[-1]
                self._runs[-1] = (event, count + 1)
                return
            if len(self._runs) == LOG_MAX_ENTRIES:
                self._omitted += self._runs.popleft()[1]
            self._runs.append((event, 1))

    def drain(self, limit):
        """Return omitted event count and oldest runs in one atomic snapshot."""
        with self._lock:
            omitted, self._omitted = self._omitted, 0
            runs = [self._runs.popleft() for _ in range(min(limit, len(self._runs)))]
        return omitted, runs

    def qsize(self):
        with self._lock:
            return len(self._runs)

    def empty(self):
        return self.qsize() == 0
