# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private form instead: on the repository's **Security** tab, choose **Report a vulnerability**, or open <https://github.com/SpiderX09/HelloShard/security/advisories/new>. Only the maintainer can read the report.

Say which version you use, whether it is the deb or the Flatpak, and how to reproduce the problem. Leave out site names, resolver URLs and anything else that identifies you, unless the problem depends on it.

HelloShard is maintained by one person, so an answer can take a few days. Once a fix is released, the changelog describes the problem and, if you like, credits you.

## Supported versions

Only the [latest release](https://github.com/SpiderX09/HelloShard/releases/latest) gets fixes.

## What counts

For example:

- another computer being able to use the proxy, which should only listen on `127.0.0.1`
- lookups leaving secure DNS while **Allow ordinary DNS as a backup** is off, other than those the guide [describes](docs/guide.md#how-names-are-looked-up)
- proxy settings left changed after HelloShard stops, or restored to the wrong values
- site names, resolver URLs or other private details in **Copy diagnostics**
- a way to get a package past the signature of the apt repository

A site that stays blocked is not a vulnerability; please open an ordinary issue for it. The guide lists the app's known [limits](docs/guide.md#limits) and what it [keeps private](docs/guide.md#privacy).
