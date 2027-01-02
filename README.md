<div align="center">

<img src="packaging/helloshard.svg" alt="" width="128">

# HelloShard

**Open sites that your network blocks by name. One button, made for GNOME.**

[![Latest release](https://img.shields.io/github/v/release/SpiderX09/HelloShard?label=release&color=6969bd)](https://github.com/SpiderX09/HelloShard/releases/latest)
[![MIT license](https://img.shields.io/badge/license-MIT-6969bd)](LICENSE)
![Ubuntu 24.04 and 26.04, or Flatpak](https://img.shields.io/badge/Ubuntu-24.04_|_26.04_|_Flatpak-fa675a)
![GTK 4](https://img.shields.io/badge/GTK_4-libadwaita-fa675a)

[**Install**](#install) · [Releases](https://github.com/SpiderX09/HelloShard/releases/latest) · [Guide](docs/guide.md) · [Changelog](CHANGELOG.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
  <img src="docs/images/home-light.png" alt="HelloShard's Home page with the proxy on, showing uptime and connection counts" width="420">
</picture>

</div>

## What it does

When you open a secure site, your browser first sends a *ClientHello* message that names the site in readable text. Some networks look for that name and block the connection.

HelloShard runs a small proxy on your own computer that splits that message, so filters that read it never see the whole name. It also looks up sites over encrypted DNS, so the network cannot read or alter those lookups.

**It is not a VPN.** It does not hide your IP address or add encryption to your traffic, and it will not get past every filter. See [what it can and cannot do](docs/guide.md#limits).

## Features

- **One button.** Turns the proxy on for your whole GNOME session, and puts your old settings back when you turn it off, log out, or recover from a crash.
- **Crash recovery.** A helper tries to restore your previous proxy settings if HelloShard exits unexpectedly. [How recovery works](docs/guide.md#what-it-changes-on-your-computer).
- **Find what works.** Compare connection methods, see HTTP status codes and tell whether a timeout occurred during connection setup, TLS or HTTP. [What the test checks](docs/guide.md#find-what-works).
- **Automatic.** When a site's connection is blocked, HelloShard quietly tries the next way of splitting, and remembers for that site the one that gets through.
- **Four ways to split.** From cutting the name in half, the fastest, to dividing it between TLS records for filters that join pieces back together.
- **Connection recovery.** If a site’s first address is slow or unreachable, HelloShard can try another address, including IPv6.
- **Secure DNS.** Encrypted lookups that move to another server when one is blocked. They never fall back to ordinary DNS unless you allow it. You can also use your own resolver, such as NextDNS.
- **Wi-Fi sign-in pages.** When a hotel or café wants you to sign in, HelloShard helps its page open, then turns secure DNS back on by itself. [How it works](docs/guide.md#signing-in-to-a-wi-fi-network).
- **Live activity.** See and search recent connections, in your language. Copied logs are in English, ready for a bug report.
- **Sites that skip HelloShard.** Your bank, your router or a site that misbehaves can open directly, set in Settings or from the Activity list.
- **Quick Settings toggle.** With the deb, turn the proxy on and off from GNOME's menu at the top right, without opening the window. The toggle shows when the proxy is starting or stopping.
- **Apps that ignore the proxy.** Steam, Discord, VS Code and other apps that skip GNOME's proxy setting get a version in your apps menu that opens them through HelloShard.
- **Feels native.** GTK 4 and libadwaita, light and dark themes, **Ctrl+H** to hide the window while the proxy runs, a **Keyboard Shortcuts** guide in the main menu, and a compact layout for narrow windows.
- **In your language.** English, German and Russian, following your desktop or chosen in Settings. Adding a language takes one file: see [Translations](docs/guide.md#translations).
- **No root, no account, no tracking.** It runs as you and keeps its settings on your computer. You can turn off GitHub update checks in Settings. See [Privacy](docs/guide.md#privacy) for what HelloShard stores and shares.

| Activity | Settings |
| :---: | :---: |
| <img src="docs/images/activity-light.png" alt="The searchable activity log" width="360"> | <img src="docs/images/settings-light.png" alt="The settings page" width="360"> |

## Install

HelloShard needs a GNOME desktop. It is tested on Ubuntu 24.04 and 26.04. On other distributions with GNOME the Flatpak should work too, but nobody has confirmed it yet: [tell us](https://github.com/SpiderX09/HelloShard/issues) how it goes.

### Ubuntu 24.04 or 26.04

Download `helloshard-linux_2.34.0_all.deb` from [Releases](https://github.com/SpiderX09/HelloShard/releases/latest), then run:

```sh
sudo apt install "$(xdg-user-dir DOWNLOAD)/helloshard-linux_2.34.0_all.deb"
```

The command finds your downloads folder whatever your language calls it. If apt ends with a note about a download "performed unsandboxed", the installation still worked: apt only read the file from your home folder.

Open **HelloShard** from your apps and press the power button. Then load the blocked page again.

**The Quick Settings toggle** is off at first. Log out and back in, then [turn it on](docs/guide.md#quick-settings-toggle).

**Updates through APT.** The package adds HelloShard's signed apt repository, so new versions arrive with your other software updates. To get only manual updates instead, delete `/etc/apt/sources.list.d/helloshard.sources`.

After upgrading, quit and reopen HelloShard. Log out and back in to load the updated Quick Settings extension.

Before removing HelloShard, turn off the proxy and quit the app. To remove the package and its APT configuration:

```sh
sudo apt purge helloshard-linux
```

### Other distributions: Flatpak

On Fedora, Debian, Arch and others, with the GNOME desktop on a 64-bit Intel or AMD computer, use the Flatpak. If you do not have the `flatpak` command yet, [set it up](https://flathub.org/setup) first. Download `helloshard-linux_2.34.0_x86_64.flatpak` from [Releases](https://github.com/SpiderX09/HelloShard/releases/latest), then run:

```sh
flatpak install --user "$(xdg-user-dir DOWNLOAD)/helloshard-linux_2.34.0_x86_64.flatpak"
```

The file is small, but HelloShard needs GNOME's shared runtime and graphics drivers, which other Flatpak apps use too. If you have none yet, the first installation downloads up to 1.2 GB, or 1.6 GB with an Nvidia graphics card, and takes a few gigabytes on your disk. They come from Flathub, the main Flatpak store; HelloShard itself is not on Flathub. Flatpak usually offers to add Flathub while installing. If it says the runtime cannot be found instead, add Flathub first: `flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo`.

Open **HelloShard** from your apps and press the power button. Then load the blocked page again. If HelloShard is missing from your apps, log out and back in.

The Flatpak does not update itself: the app tells you when a new version is out, and you install the new file the same way. Install either the Flatpak or the deb, not both; if both are installed, only one can run at a time.

Turn off the proxy and quit HelloShard before removing it with `flatpak uninstall --user io.github.SpiderX09.HelloShard`.

## Run from source

```sh
sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 python3-pytest
git clone https://github.com/SpiderX09/HelloShard
cd HelloShard
python3 src/run_helloshard.py     # run the app
python3 -m pytest                 # run the tests
bash packaging/build-deb.sh       # build the package into dist/
```

The [guide](docs/guide.md#source-layout) explains how the code is laid out. Bug reports and ideas are welcome in [Issues](https://github.com/SpiderX09/HelloShard/issues).

## Credits

HelloShard's proxy engine builds on [SNIper by Reuzola](https://github.com/Reuzola/SNIper). Both are released under the [MIT License](LICENSE).

The code, the tests and most of the texts are written by an AI assistant, [Claude](https://claude.ai). SpiderX09 decides what HelloShard does, tests it and uses it.
