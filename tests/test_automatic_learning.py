"""A successful retry is not necessarily evidence for a particular method."""
from contextlib import ExitStack
import queue
import socket

import pytest

from helloshard import learned, proxy, shaping
from helloshard.records import Records
from test_finder import _client_hello


def _split_hello():
    hello = _client_hello()
    start, _ = shaping.find_sni(hello)
    return b"".join(shaping._records(hello, start - 9))


def _collision():
    # With a short hello, cutting the two records into pieces at their
    # common boundary can produce exactly the writes of Record split.
    hello = _client_hello()
    start, end = shaping.find_sni(hello)
    # Make a short first record independent of OpenSSL's other extensions.
    hello = shaping._records(hello, end)[0]
    middle = (start + end) // 2
    assert len(hello) + 5 <= 2 * middle
    return hello, middle


def _attempt(memory, hello, failures, host="store.alpha.test", frag=1,
             reject=False, second=None, before_result=None):
    """Each early socket refuses the handshake. Exercise the real selection
    loop, then drive the relay's success or rejection callback directly."""
    log = queue.Queue()
    with ExitStack() as stack:
        def pair():
            return tuple(stack.enter_context(s) for s in socket.socketpair())

        opened = []

        def connect(timeout):
            remote, site = pair()
            opened.append(remote)
            if len(opened) <= failures:
                site.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
            else:
                site.sendall(b"\x16\x03\x03\x00\x01x")
            return remote

        client, _app = pair()
        chosen, _, answered, broke, resend = proxy._automatic(
            client, connect(1), host, 443, frag, log, hello, connect,
            lambda sock: None, memory, Records(), memory.snapshot())
        if answered is not None:
            assert chosen is opened[-1] and len(opened) == failures + 1
            if second is not None:
                resend(second)
            if before_result:
                before_result()
            (broke if reject else answered)()
        else:
            assert len(opened) == failures
    return [e.kind for e in log.queue]


@pytest.mark.parametrize("hello", [lambda: _client_hello("127.0.0.1"), _split_hello])
def test_identical_retries_do_not_spread(tmp_path, hello):
    path = tmp_path / "learned.json"
    memory = learned.Learned(path, network=lambda: "lab")
    for host in ("store.alpha.test", "store.beta.test"):
        memory.failed(host)
        assert _attempt(memory, hello(), 3, host) == ["connection_retry"] * 3
        assert not memory.failed_lately(host)
    assert not path.exists()
    for name in ("img.alpha.test", "other.gamma.test"):
        assert memory.order(name, 1)[0] == (shaping.SPLIT_NAME, 1)


def test_preserve_saved_size_and_rejections(tmp_path):
    path = tmp_path / "learned.json"
    memory = learned.Learned(path)
    host = "store.alpha.test"
    memory.worked(host, shaping.PIECES, 8)
    memory.rejected(host, shaping.RECORDS, 1)
    order = memory.order(host, 1)
    assert len(order) == 5
    saved = path.read_bytes()
    assert _attempt(memory, _split_hello(), 4) == ["connection_retry"] * 4
    assert _attempt(memory, _split_hello(), 0, reject=True) == ["handshake_failed"]
    assert memory.order(host, 1) == order and path.read_bytes() == saved


def test_collision_only_affects_indistinguishable_methods(tmp_path):
    hello, size = _collision()
    memory = learned.Learned(tmp_path / "learned.json")
    host = "store.alpha.test"
    attempts = memory.order(host, size)
    assert shaping.ambiguous_methods(hello, attempts) == {
        (shaping.RECORDS, size), (shaping.RECORDS_PIECES, size)}
    for failures in (1, 3):
        assert "learned" not in _attempt(memory, hello, failures, frag=size)
        assert memory.get(host) is None
    assert "learned" in _attempt(memory, hello, 2, frag=size)
    assert memory.get(host) == (shaping.PIECES, size)


def test_later_hello_and_truncated_record_cannot_teach(tmp_path):
    memory = learned.Learned(tmp_path / "learned.json")
    hello = _client_hello()
    assert "learned" not in _attempt(memory, hello, 1, second=_client_hello("127.0.0.1"))
    assert "learned" not in _attempt(memory, hello[:-1], 1)
    assert not len(memory)


def test_recovery_from_old_network_cannot_clear_new_failure(tmp_path):
    memory = learned.Learned(tmp_path / "learned.json")
    host = "store.alpha.test"

    def switch():
        memory.forget_failures()
        memory.failed(host)

    assert not _attempt(memory, _split_hello(), 0, before_result=switch)
    assert memory.failed_lately(host)
    assert not _attempt(memory, _split_hello(), 0, before_result=switch, reject=True)


def test_exhausted_fallback_attempts_remain_visible(tmp_path):
    memory = learned.Learned(tmp_path / "learned.json")
    assert _attempt(memory, _split_hello(), 4) == ["connection_retry"] * 3 + ["attempts_failed"]


def test_layout_matches_actual_writes_across_piece_sizes():
    hello, _ = _collision()

    class Recorder:
        def __init__(self):
            self.writes = []

        def sendall(self, data):
            self.writes.append(data)

    for record in (hello, _client_hello()):
        for size in range(1, 513):
            tries = [(method, size) for method in learned.ORDER]
            writes = []
            for attempt in tries:
                sock = Recorder()
                shaping.send_hello(sock, record, *attempt, ack_wait=0)
                writes.append(sock.writes)
            repeated = {attempt for attempt, chunks in zip(tries, writes)
                        if writes.count(chunks) > 1}
            assert shaping.ambiguous_methods(record, tries) == repeated
