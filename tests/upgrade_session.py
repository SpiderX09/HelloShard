"""Run under dbus-run-session with the released 2.9.1 deb and a new deb.

Replace the installed tree during a live tunnel. The old process predates the
crash guard, so the new version must recover its settings after a crash.
"""
import hashlib
import multiprocessing
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from endurance import tunnel, transfer

OLD_SHA256 = "47c2ab65504e5365458072ea3c9868cbc202a507335eaa4f7ecd96a598de59e1"
PROXY = "org.gnome.system.proxy"


def snapshot():
    return sorted(subprocess.check_output(["gsettings", "list-recursively", PROXY]).splitlines())


def old_session(home, new):
    tree = home / "installed"
    src = tree / "usr/lib/helloshard-linux/src"
    original = snapshot()
    # Import from the extracted package, ahead of the checkout used by endurance.
    sys.path.insert(0, str(src))
    from helloshard import __version__, learned, linuxprefs, linuxproxy, linuxsettings, server, skiplist
    assert __version__ == "2.9.1"
    assert linuxsettings.save_linux_settings(dict(port=9081, method=2, check_updates=False))
    linuxprefs.save_language("de")
    linuxprefs.save_custom_doh_url("https://resolver.test/dns-query")
    skiplist.save(["example.test"])
    learned.shared().worked("example.test", 2, 2)
    assert linuxproxy.acquire_app_lock()
    proxy = server.ProxyServer()
    proxy.start(0, 2, True)
    try:
        active = snapshot()
        assert active != original
        with tunnel(proxy.port) as (client, remote):
            transfer(client, remote, b"before")
            tree.rename(home / "previous")
            subprocess.run(["dpkg-deb", "-x", new, tree], check=True)
            run = [sys.executable, src / "run_helloshard.py"]
            version = subprocess.check_output(["dpkg-deb", "-f", new, "Version"]).decode().strip()
            assert subprocess.check_output(run + ["--version"]).decode().strip() == "HelloShard " + version
            subprocess.run(run + ["--recover"], check=True)
            assert snapshot() == active
            transfer(remote, client, b"after")
    finally:
        proxy.stop()
    assert snapshot() == original
    # Leave an orphaned 2.9.1 record in the private settings backend.
    linuxproxy.proxy_enable("127.0.0.1:9081")
    assert snapshot() != original


def check_upgrade(home, old, new):
    if hashlib.sha256(old.read_bytes()).hexdigest() != OLD_SHA256:
        raise ValueError("Expected the published HelloShard 2.9.1 deb")
    tree = home / "installed"
    src = tree / "usr/lib/helloshard-linux/src"
    os.environ.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
                      XDG_STATE_HOME=str(home / ".local/state"), GSETTINGS_BACKEND="keyfile",
                      XDG_CURRENT_DESKTOP="GNOME", GIO_USE_VFS="local", PYTHONDONTWRITEBYTECODE="1")
    subprocess.run(["dpkg-deb", "-x", old, tree], check=True)
    subprocess.run(["gsettings", "set", PROXY + ".http", "port", "3128"], check=True)
    original = snapshot()
    # A separate interpreter owns the old imports and releases its lock on exit.
    owner = multiprocessing.get_context("spawn").Process(target=old_session, args=(home, new))
    owner.start()
    owner.join(60)
    if owner.is_alive():
        owner.kill()
        owner.join()
        raise TimeoutError("Old session did not finish")
    assert owner.exitcode == 0
    assert snapshot() != original
    subprocess.run([sys.executable, src / "run_helloshard.py", "--recover"], check=True)
    assert snapshot() == original

    sys.path.insert(0, str(src))
    from helloshard import learned, linuxprefs, linuxsettings, skiplist
    settings = linuxsettings.load_linux_settings()
    assert (settings["port"], settings["method"], settings["check_updates"]) == (9081, 2, False)
    assert linuxprefs.load_language() == "de"
    assert linuxprefs.load_custom_doh_url() == "https://resolver.test/dns-query"
    assert skiplist.load() == ["example.test"]
    assert learned.shared().get("example.test") == (2, 0)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check_upgrade(Path(directory), Path(sys.argv[1]), Path(sys.argv[2]))
        print("Live upgrade and old session recovery passed")
