"""Private crash helper. Started by linuxproxy with the app lock inherited."""
import fcntl
import os
from pathlib import Path
import sys


def main():
    # Isolated Python (-I) ignores PYTHONPATH and the working directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from helloshard.linuxproxy import _APP_LOCK, recover_orphaned_proxy

    if len(sys.argv) != 2:
        return
    lock_fd = int(sys.argv[1])
    if not os.path.samestat(os.fstat(lock_fd), _APP_LOCK.stat()):
        raise RuntimeError("Missing the HelloShard session lock.")
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    os.write(1, b"R")
    # Sleep in the kernel. A clean restore sends a byte. EOF means the
    # owner disappeared, including SIGKILL or an unexpected exec.
    if not os.read(0, 1):
        recover_orphaned_proxy()


if __name__ == "__main__":
    main()
