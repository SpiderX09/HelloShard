"""Opt-in loopback endurance test. Run with python3 tests/endurance.py."""
import argparse
import math
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

HOST = "127.0.0.1"
BLOCK = bytes(range(256)) * 128


def resources():
    return threading.active_count(), len(os.listdir("/proc/self/fd"))


def wait_for(predicate, reason):
    deadline = time.monotonic() + 5
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{reason}: threads, fds = {resources()}")
        time.sleep(0.01)


@contextmanager
def tunnel(port):
    with socket.create_server((HOST, 0)) as listener:
        listener.settimeout(5)
        with socket.create_connection((HOST, port), timeout=5) as client:
            client.sendall(b"CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % listener.getsockname()[1])
            with listener.accept()[0] as remote:
                remote.settimeout(5)
                reply = b""
                while not reply.endswith(b"\r\n\r\n"):
                    chunk = client.recv(256)
                    if not chunk or len(reply) > 4096:
                        raise RuntimeError("Incomplete CONNECT response")
                    reply += chunk
                if not reply.startswith(b"HTTP/1.1 200 "):
                    raise RuntimeError("CONNECT failed")
                yield client, remote


def transfer(sender, receiver, data):
    sender.sendall(data)
    remaining = memoryview(data)
    while remaining:
        chunk = receiver.recv(len(remaining))
        if not chunk or chunk != remaining[:len(chunk)]:
            raise RuntimeError("Missing or corrupt payload")
        remaining = remaining[len(chunk):]


def burst(port, blocks):
    with tunnel(port) as (client, remote):
        for _ in range(blocks):
            transfer(client, remote, BLOCK)
            transfer(remote, client, BLOCK)
        client.shutdown(socket.SHUT_WR)
        if remote.recv(1):
            raise RuntimeError("Expected end of upload")
        transfer(remote, client, b"finished")


def run(args):
    from helloshard import server, shaping

    proxy = server.ProxyServer()
    # Exercise Automatic even though our synthetic destinations are loopback.
    proxy.skip = ()
    baseline = resources()
    started = time.monotonic()
    cpu = time.process_time()
    total = 0
    for cycle in range(args.cycles):
        proxy.start(0, 1, True, method=shaping.AUTO)
        try:
            with tunnel(proxy.port) as (client, remote):
                with ThreadPoolExecutor(args.workers) as pool:
                    for batch in range(args.rounds):
                        jobs = [pool.submit(burst, proxy.port, args.blocks)
                                for _ in range(args.workers)]
                        server.clear_caches()
                        for job in jobs:
                            job.result()
                        transfer(client, remote, b"ping")
                        transfer(remote, client, b"pong")
                        wait_for(lambda: proxy.connections[0] == 1, "Burst did not drain")
                        if (batch + 1) % 100 == 0:
                            print(f"cycle={cycle+1} round={batch+1} threads/fds={resources()}",
                                  flush=True)
                        time.sleep(args.pause)
                # Stop with the long-lived connection still open.
                proxy.stop()
                if client.recv(1) or remote.recv(1):
                    raise RuntimeError("Tunnel still carrying data after stop")
        finally:
            if proxy.has_session:
                proxy.stop()
        wait_for(lambda: proxy.connections[0] == 0 and resources() == baseline,
                 "Session did not drain")
        if proxy.connections[1] != 1 + args.rounds * args.workers:
            raise RuntimeError("Unexpected session connection count")
        total += proxy.connections[1]
        rss = Path("/proc/self/status").read_text().split("VmRSS:")[1].split()[0]
        print(f"cycle={cycle+1} tunnels={total} threads/fds={resources()} "
              f"rss_kib={rss} time_s={time.monotonic()-started:.2f} "
              f"cpu_s={time.process_time()-cpu:.2f}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=5)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--workers", type=int, choices=range(1, 33), default=8)
    parser.add_argument("--blocks", type=int, default=4)
    parser.add_argument("--pause", type=float, default=0.1)
    args = parser.parse_args()
    if min(args.cycles, args.rounds, args.blocks) < 1 or not 0 <= args.pause < math.inf:
        parser.error("Counts must be positive and pause must be nonnegative")
    with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {
        "HOME": home, "XDG_CONFIG_HOME": home, "XDG_STATE_HOME": home,
        "GSETTINGS_BACKEND": "keyfile",
    }):
        with patch("helloshard.server.proxy_enable", return_value=None), \
                patch("helloshard.server.proxy_restore", return_value="restored"):
            run(args)


if __name__ == "__main__":
    main()
