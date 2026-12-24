"""Notice when a TLS connection is cut off partway."""
from __future__ import annotations


class Records:
    """Follows the TLS records at the start of a site's side of a connection.

    A site that has nothing to say goes quiet between records. Silence in the
    middle of one means the rest was lost on the way: some networks let a
    connection begin and then cut it off after a few packets.
    """
    WATCHED = 1 << 20       # bytes; a connection that got this far is not cut off

    def __init__(self):
        self.received = 0
        self._header = b""
        self._left = 0      # bytes still to come in the current record
        self._active = True

    @property
    def partial(self):
        return self._active and bool(self._left or self._header)

    def feed(self, data):
        self.received += len(data)
        if not self._active:
            return
        at = 0
        while at < len(data):
            if self._left:
                step = min(self._left, len(data) - at)
                self._left -= step
                at += step
                continue
            step = 5 - len(self._header)
            self._header += data[at:at + step]
            at += step
            if not 20 <= self._header[0] <= 24:
                self._active = False            # not TLS
                return
            if len(self._header) == 5:
                self._left = int.from_bytes(self._header[3:], "big")
                self._header = b""
        if self.received >= self.WATCHED:
            self._active = False
