"""Sites that skip HelloShard: they open directly, without the proxy.

The list goes into GNOME's own proxy exceptions (ignore-hosts) while the
proxy is on, so browsers never send these sites to HelloShard. Apps opened
through HelloShard get it as no_proxy and, for Chromium, --proxy-bypass-list.
Anything that still arrives for a listed site is passed on unsplit.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import unicodedata

# GNOME's own defaults, always kept.
LOOPBACK = ("localhost", "127.0.0.0/8", "::1")
# Devices on the local network: routers, printers, NAS.
LOCAL_NETWORK = ("*.local", "*.lan", "*.home.arpa", "10.0.0.0/8", "172.16.0.0/12",
                 "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")
MAX_SITES = 200

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*$")


def _default_path():
    from helloshard.linuxsettings import CONFIG_DIR
    return CONFIG_DIR / "skip-sites.json"


def ascii_name(name):
    """A name in the form browsers and DNS use: 'почта.рф' becomes
    'xn--80a1acny.xn--p1ai'. Anything that cannot be a name is left as it is."""
    if name.isascii():
        return name
    labels = re.split("[.\u3002]", unicodedata.normalize("NFKC", name).lower())
    if not all(c == "-" or unicodedata.category(c)[0] in "LMN"
               for label in labels for c in label):
        return name
    return ".".join(label if label.isascii()
                    else "xn--" + label.encode("punycode").decode("ascii")
                    for label in labels)


def clean(text):
    """A list entry from what someone typed or pasted, or None: a site name
    (which covers its subdomains too), an IP address or a network."""
    text = (text or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = re.split("[/?#]", text, maxsplit=1)[0] if not _looks_like_network(text) else text
    text = text.rsplit("@", 1)[-1]
    if text.startswith("*."):
        text = text[2:]
    text = text.strip(".")
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        host, _, port = text.partition(":")
        if not port.isdigit():
            return None
        text = host
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        pass
    else:
        if network.num_addresses == 1:
            return str(network.network_address)
        return str(network)
    text = ascii_name(text)
    return text if _HOSTNAME.match(text) else None


def _looks_like_network(text):
    head, _, tail = text.partition("/")
    if not tail.isdigit():
        return False
    try:
        ipaddress.ip_address(head)
    except ValueError:
        return False
    return True


def is_address(entry):
    try:
        ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return False
    return True


def matches(host, entries):
    """Whether `host` (a name or an address) is covered by the list."""
    host = (host or "").strip("[]").lower().rstrip(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    for entry in entries:
        if address is not None:
            if is_address(entry) and address in ipaddress.ip_network(entry, strict=False):
                return True
            continue
        if entry.startswith("*."):
            if host.endswith(entry[1:]):
                return True
        # Compared first: this runs for every connection, and telling whether
        # an entry is an address is slow.
        elif (host == entry or host.endswith("." + entry)) and not is_address(entry):
            return True
    return False


def everything(sites, local):
    """All entries in effect, in GNOME's own form."""
    entries = list(LOOPBACK) + (list(LOCAL_NETWORK) if local else [])
    for site in sites:
        entries.append(site)
        if not is_address(site):
            entries.append(f"*.{site}")
    return list(dict.fromkeys(entries))


def gnome_hosts(original, sites, local):
    """GNOME's ignore-hosts while HelloShard is on: what was there, plus ours."""
    return list(dict.fromkeys(list(original) + everything(sites, local)))


def no_proxy(entries):
    """`entries` from everything(), for the no_proxy variable. Most tools read
    a name there as itself and its subdomains, and some cannot read networks,
    so 127.0.0.1 is named too."""
    names = [e[2:] if e.startswith("*.") else e for e in entries]
    return ",".join(dict.fromkeys(names + ["127.0.0.1"]))


def chromium_bypass(entries):
    """`entries` from everything(), for Chromium's --proxy-bypass-list."""
    return ";".join(list(entries) + ["<local>"])


def load(path=None):
    path = path or _default_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    sites = data.get("sites") if isinstance(data, dict) else None
    if not isinstance(sites, list):
        return []
    cleaned = [clean(s) for s in sites if isinstance(s, str)]
    return list(dict.fromkeys(s for s in cleaned if s))[:MAX_SITES]


def save(sites, path=None):
    path = path or _default_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".skip-sites-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"sites": list(sites)[:MAX_SITES]}, handle, indent=1)
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
