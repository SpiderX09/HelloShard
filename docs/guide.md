# HelloShard guide

## Using it

Press the power button to turn the proxy on, and press it again to turn it off. Closing the window while it is on asks whether to stop it or keep it running in the background. Open HelloShard again to get the window back.

Open **Keyboard Shortcuts** in the main menu to see the keys available in the app. In narrow windows, the page buttons move to the bottom and the connection statistics stack vertically.

| Shortcut | Action |
| --- | --- |
| <kbd>Ctrl</kbd>+<kbd>?</kbd> or <kbd>Ctrl</kbd>+<kbd>/</kbd> | Show keyboard shortcuts |
| <kbd>Ctrl</kbd>+<kbd>P</kbd> | Turn the proxy on or off |
| <kbd>Ctrl</kbd>+<kbd>F</kbd> | Search activity |
| <kbd>Ctrl</kbd>+<kbd>T</kbd> | Find what works for a blocked site |
| <kbd>Alt</kbd>+<kbd>1</kbd> / <kbd>2</kbd> / <kbd>3</kbd> | Home / Activity / Settings |
| <kbd>Ctrl</kbd>+<kbd>H</kbd> | Hide the window while the proxy is on. Open HelloShard again to return. |
| <kbd>Ctrl</kbd>+<kbd>W</kbd> | Close the window |
| <kbd>Ctrl</kbd>+<kbd>Q</kbd> | Stop the proxy and quit |

### Activity history

Activity keeps the most recent 2,000 rows in memory. Consecutive identical messages share a row with a repeat count. While the window catches up, another 2,000 groups of messages can wait. If that buffer fills, Activity reports how many older events were omitted. Diagnostics count omitted events separately because the individual details are gone. Connections continue normally.

HelloShard keeps recording events while Activity is hidden. It waits until you first open Activity to build the list on screen. After that, it can update a few rows in the background so the list reopens quickly. After a busy period, the list may take a moment to refresh. If you scroll back to read older entries, HelloShard keeps tracking your place as new entries arrive, as long as the older entries are still in the log.

**Copy diagnostics** reports how many Activity rows are currently stored and whether the log is full. Searches and filters do not affect the count. Clearing the log resets it, and Undo counts restored rows again. The report omits the contents of the rows.

**Copy Log** copies the rows you see, in English whatever language HelloShard uses, so a bug report reads the same for everyone. Search or press **Show Only Problems** first to copy only those rows. **Clear Log** can be undone for a few seconds.

## Settings

| Setting | Default | When to change it |
| --- | --- | --- |
| Method | Automatic | To always use one method. See [Methods](#methods). Before 2.6 the default was Small pieces; your choice is kept on upgrade. |
| Piece size | 2 bytes | For the methods that send small pieces, including Automatic when it falls back to them. Smaller is harder to read, larger is faster. |
| Port | 8881 | Only if another app already uses it. |
| Secure DNS | On | Turn it off to use your system's DNS. |
| Allow ordinary DNS as a backup | Off | If sites stop loading because your network blocks secure DNS. Your network can then read and alter lookups. |
| Custom resolver URL | Empty | To use your own DNS-over-HTTPS service, such as `https://dns.nextdns.io/your-profile-id`. |
| Sites that skip HelloShard | Local network | For sites that do not work through HelloShard, or that you want to reach directly. See [Sites that skip HelloShard](#sites-that-skip-helloshard). |
| Language | Same as the system | To use HelloShard in another language than your desktop. It changes when HelloShard opens again; **Restart Now** does that for you, and turns the proxy back on if it was on. |
| Turn on at login | Off | To start the proxy in the background when you log in. |
| Check for updates | On | After setup, the app checks GitHub at startup and every 24 hours while running, through the proxy while it is on. A check that fails says so here, and is repeated when you turn the proxy on. Turn this off to stop those checks. |
| Detailed activity | Off | When tracking down a problem. It shows every internal event, always in English. |

You can change settings while the proxy is on. HelloShard offers to restart it when a change needs that.

### Methods

Each method changes only how the start of a connection is sent. The site receives exactly the same message.

| Method | What it does | Speed |
| --- | --- | --- |
| Small pieces | Sends the start of the first message a few bytes at a time, then cuts the name into pieces. | Slower |
| Name split | Cuts the message in two places through the site's name. | Fastest |
| Record split | Divides the site's name between two TLS records. Gets past filters that join packets back together but read one record at a time. | Fast |
| Record split + pieces | Both. | Slowest |
| Automatic | Starts with Name split, or with what already works on this network, and moves on to the next method on a site that blocks it. | Fast |

#### Automatic

With **Automatic**, HelloShard sends each new connection the way it last worked for that site. A site it does not know starts with what works for other addresses of the same site, such as `img.example.org` after `www.example.org`, or else for several other sites on the same network. Otherwise it starts with Name split. If the site resets the connection or answers with anything but the start of a secure connection, HelloShard opens a fresh one and tries the others in turn: Name split, Record split, Small pieces, Record split + pieces. If the site stays silent for a few seconds, the next method starts beside the first, and whichever is answered first is used. Your browser waits a little longer, and sees nothing else.

Some sites ask the browser for a second ClientHello, which names the site again. HelloShard splits that one the same way, with every method.

Sometimes a reply is not the site's: a filter can answer with a certificate of its own, or let the connection begin and cut it at once. Your browser then shows an error, and HelloShard cannot start that connection again on its behalf. It notes that the method led nowhere, says so in Activity, and starts with another one next time, so reload the page. The note lasts ten minutes, or until the network changes, and is never saved. A site whose own certificate is bad causes the same note, which does no harm: your browser still decides whether to trust it.

If the app closes its connection while Automatic is still waiting for the site, HelloShard stops trying other methods. That does not count as a failure of the site.

All methods together get ten seconds. When every method was tried and none was answered, HelloShard gives that site only three seconds for the next minute, or until the network changes, so a dead site does not hold up every page that refers to it.

Some connections give Automatic no way to tell which method helped. For example, the first TLS record may contain no readable site name, or two methods may send exactly the same data in the same pieces. HelloShard can still retry on a fresh connection. In these cases it keeps the existing preference and reports connection problems without blaming a particular method. A successful connection still clears the shorter wait for that site.

When the method is distinguishable, it is remembered for that site once your browser has accepted the site's certificate and the site has replied again, so a block page that answers in its place is not. The next connections go straight through. When nothing gets through, Activity says so; this alone does not identify the cause (see [Limits](#limits)).

Methods are remembered separately for each network, because filters differ: what works at home may not work on mobile data. HelloShard tells networks apart by the router's hardware address, of which it stores only a salted hash. A method not used for 30 days is dropped.

Only sites that need something other than what HelloShard would try first are remembered, up to 1,000, in `~/.local/state/sniper/learned-methods.json`. The list never leaves your computer. **Copy diagnostics** includes how many sites it holds, never which ones. **Settings → Remembered sites → Forget** empties it.

A slow site can make Automatic move on when it did not need to. That costs a moment, and the method it then remembers still works.

### Find what works

If the network changes or the computer wakes during a test, HelloShard asks you to test again. It does not use a result from the previous connection to recommend or remember a method.

Press **Site Still Blocked?** on Home, or **Find what works** in Settings, and enter a site name. From **Activity**, open the menu beside a connection and choose **Test …** to have the name filled in. If you paste a URL, HelloShard uses only the name. For each method, the test opens the site's home page over HTTPS and downloads about the first 64 KB. It starts the connections half a second apart, because some filters are reported to freeze a site that is opened several times at once. It checks the certificate, sends no browser cookies, and names itself to the site as HelloShard. It follows up to three redirects, only within the same site, with or without `www.`. It cannot test a specific page, account, video or QR login.

The download matters because some networks let every connection begin and then cut it off after a few packets. A site then seems to answer, but its pages never load. The test reports this as **The connection was cut off partway**. Most home pages are long enough to show it; when one is not, the result says so.

**DNS privacy.** With Secure DNS on, this manual comparison also asks the system resolver for the site name to test **Without HelloShard**. That lookup can be visible to the network even when ordinary DNS fallback is off. Normal proxy traffic keeps its existing DNS policy.

Press **Ctrl+T** to open the test with the keyboard. Enter a site and press **Enter**. Focus moves from the progress message to the result unless you move away during the test. Press **Tab** to review the available actions and individual methods.

Each row shows the HTTP status and elapsed time after DNS resolution, or the connection error. A timeout can occur while opening the connection, negotiating TLS or waiting for HTTP. If the initial secure lookup fails, no methods are tested. A 2xx response or 3xx redirect confirms a reply to this request, and only counts as working if the page kept arriving. While the proxy is on, the test uses its active DNS and method settings. Pending edits take effect after a restart. While off, the test uses the settings selected for the next start.

If several splitting methods get a reply, the result highlights your current method when it worked. Otherwise, HelloShard offers the first successful method in its preference order. **Use This Method** restarts a running proxy and applies other pending settings too. Automatic can remember the successful method. A refusal on the direct tests does not trigger a method change. When the two unsplit tests return different HTTP codes and one is an error, compare both codes. They describe individual requests and cannot establish why the replies differed. If any test gets HTTP 429, HelloShard advises waiting and skips method recommendations and learning for this run.

| Result | What to try |
| --- | --- |
| TLS handshake timed out | The connection opened. Try another site to see whether secure connections fail elsewhere. |
| No valid HTTP reply after TLS | The certificate passed verification. Check the page in your browser. |
| HTTP 401 or 403 | The connection reached the site, but it denied this request. Some sites, such as Wikipedia, refuse automated tests like this one. Try the page in a browser. |
| Cut off partway | The site answered, then nothing more arrived. Splitting changes only the start of a connection, so it may not get past a network that does this. Try another network, or a VPN. |
| HTTP 405 | The server refused this kind of request. The page may open normally in a browser. |
| HTTP 429 | Wait before testing again. Each test makes several requests, and downloads up to about half a megabyte. |
| HTTP 5xx | The server or a gateway reported an error. Try again later. |
| Certificate rejected | Check the name and system clock. Keep certificate verification enabled. |
| Connection closed, refused or timed out | Check another site and your connection. These errors alone cannot establish filtering. |

### Apps that ignore the proxy

HelloShard points GNOME's proxy setting at itself, and most browsers follow that setting. Some apps do not: Steam, Discord, Spotify, VS Code, many other apps built on Electron, and command-line tools. They connect directly, and stay blocked even while the proxy is on.

In **Settings → Apps That Ignore the Proxy**, choose **Add App…** and pick the app. HelloShard adds a version of it to your apps menu, such as "Discord (HelloShard)". Opening that version turns the proxy on if it is off, then starts the app with the proxy handed to it directly:

- in the standard proxy variables (`http_proxy`, `https_proxy` and their upper-case spellings), which most command-line tools and many other programs read;
- and for apps built on Chromium or Electron, which ignore those, as `--proxy-server`. HelloShard spots these apps by the files Chromium installs next to them; the **Use the Chromium proxy option** switch under each app overrides that guess.

The launcher asks HelloShard itself which port the proxy is on, so the app's traffic never goes to another program that happens to use that port. If the proxy does not turn on, the app is not opened, and a notification says so.

Close the app before opening its HelloShard version: apps such as Steam, Discord and VS Code allow only one copy, and a second start only hands over to the copy already open, without the proxy. Some apps ignore both ways of being given a proxy; HelloShard cannot help those.

The menu entries live in `~/.local/share/applications/` as `io.github.SpiderX09.HelloShard.Open.*.desktop`. Removing an app in Settings deletes its entry. This is not available in the Flatpak, whose sandbox can neither add menu entries nor start other apps.

### Quick Settings toggle

The deb adds a **HelloShard** toggle to GNOME's Quick Settings, the menu at the top right of the screen. It turns the proxy on and off without opening the window, and a HelloShard icon shows in the top bar while the proxy is on. Turning the proxy on starts HelloShard in the background if needed. The toggle shows **Starting…** or **Stopping…** during a change and ignores extra clicks until it finishes. Turning the proxy off from the toggle while the window is closed also quits HelloShard. The arrow beside the toggle has **Open HelloShard**.

The toggle is a GNOME Shell extension, off until you turn it on. After installing or upgrading the deb, log out and back in to load the new extension code. If the toggle is off, turn on **HelloShard** in the Extensions app, or run:

```sh
gnome-extensions enable helloshard@spiderx09.github.io
```

It follows your desktop's language rather than HelloShard's Language setting. It works with GNOME 46 to 51, which covers Ubuntu 24.04, 26.04 and 26.10. The Flatpak cannot add it, as extensions are part of the desktop rather than of an app. It is not on extensions.gnome.org, which does not accept AI-written extensions. The toggle only asks HelloShard to turn the proxy on or off; it changes nothing itself.

### Sites that skip HelloShard

Sites in **Settings → Sites That Skip HelloShard** open directly, as if HelloShard were off. Use it for a site that does not work through HelloShard, or one you would rather reach directly, such as your bank. You can also add a site from **Activity**: open the menu beside one of its connections and choose **Skip HelloShard for …**.

Enter a site name, such as `mybank.com` or `почта.рф`, which covers its subdomains too, an IP address, or a network such as `192.168.1.0/24`. Names in other alphabets are shown in the form browsers use, which starts with `xn--`. **Local network**, on by default, covers devices nearby: names ending in `.local`, `.lan` or `.home.arpa`, and private addresses.

While the proxy is on, HelloShard adds the list to GNOME's own proxy exceptions, next to any already there, and changes them at once when you edit the list. Turning the proxy off puts back what was there, unless another app changed it meanwhile; HelloShard then leaves it alone. Apps opened through HelloShard get the list as `no_proxy`, and Chromium-based ones also as `--proxy-bypass-list`. A listed site that reaches HelloShard anyway, from a program that ignores these exceptions, is passed on without splitting.

The list is kept in `~/.config/sniper/skip-sites.json`, up to 200 entries.

### How names are looked up

With secure DNS on, HelloShard tries its built-in DNS-over-HTTPS servers in turn. If all of them fail, the site does not load. It uses ordinary DNS, which your network can read and alter, only if you turn on **Allow ordinary DNS as a backup**, or while you [sign in to a Wi-Fi network](#signing-in-to-a-wi-fi-network).

HelloShard caches DNS answers and shares simultaneous lookups for the same name. When several new names need resolving, it can reuse up to twelve encrypted connections to the same resolver and profile, each for up to 45 seconds from connection setup. A lookup that finds none free takes whichever is ready first, a new connection or one that another lookup is done with. This saves repeated handshakes. The resolver can associate queries sent over one connection. Turning the proxy off closes the idle connections.

A built-in server that does not answer is tried last for two minutes, then by one lookup at a time, with longer breaks of up to 16 minutes while it stays unreachable. If all of them have failed, as after an outage, the one left alone the longest goes first, so each gets a turn within a few lookups. If two servers report that a site’s own DNS records are broken, HelloShard stops there: ordinary DNS is not asked, even as a backup, because a forged answer looks the same.

Some DNS services block a name, such as an ad server, by answering `0.0.0.0`. HelloShard does not connect there, because that address leads to your own computer. Activity shows the name as blocked by your DNS service.

A public name can also point at your own computer, router or another device on your network. A hostile page could use that to reach them, which browsers cannot fully check for behind a proxy. HelloShard does not open such names, and Activity says why. This includes the addresses Tailscale uses, `100.64.0.0` to `100.127.255.255`, and the public IPv6 addresses of devices on the same network as your computer. It cannot tell for devices on another part of your network, such as a guest network. If you reach your own server or device by a name like that, add it to [Sites that skip HelloShard](#sites-that-skip-helloshard). Addresses you enter directly, local names and entries in `/etc/hosts` work as before. With Secure DNS off, or during a Wi-Fi sign-in, only names that point at your own computer are refused, because your network's DNS may name its own devices.

When a site has several addresses, HelloShard tries IPv4 first. If the connection fails or takes more than 250 milliseconds, it can try another address, including IPv6 when available. These attempts share a ten-second connection timeout. Only the first successful connection receives the browser’s data. Once a site responds, HelloShard passes its response back to the browser, including any access restrictions.

When the desktop reports a network change or the computer wakes from sleep, HelloShard clears cached DNS answers, resolver failures and IPv4 and IPv6 route information. It closes its secure DNS connections and starts interrupted lookups again at once, without waiting for those stuck on the old network. The first lookup after waking checks for sleep even if the window has not refreshed yet. Automatic ignores late results from the previous connection. When another route becomes available, HelloShard closes connections whose local address is gone, or whose traffic now leaves by another network, so apps can reconnect. That includes a hotspot that stays connected after you plug in a cable, and connections from before a VPN took over. Changing between cable and Wi-Fi at the same router leaves connections open. Two networks that use the same range of addresses look like one, so connections between them can still wait, for up to two minutes. If the network switch interrupted a download or stream, you may need to retry it in the app. A site that stops acknowledging data is given up after two minutes.

Your network can still see the IP addresses you connect to.

A **custom resolver** is used on its own. If it fails, the lookup fails rather than fall back to another service. Finding the resolver itself uses your system's DNS. HelloShard then goes back to the address that last worked for up to an hour, so it does not depend on the DNS of a network you just joined. The resolver's certificate is checked every time.

Names that only your computer or network knows use your system's DNS instead: anything in `/etc/hosts`, single-word names, and endings such as `.local` and `.lan`.

### Signing in to a Wi-Fi network

Hotels, cafés and trains often show a sign-in page before they let you online. Until you have signed in, such a network usually blocks secure DNS, and only its own DNS may know where the page is. So with secure DNS on, the page cannot open through HelloShard.

When your desktop notices such a network, HelloShard says so in its window, or with a notification. Choose **Sign In…**, then **Open Sign-In Page**. HelloShard then uses the network's own DNS and opens the page in your browser.

**DNS privacy.** During the sign-in, the network can read and alter every lookup that goes through HelloShard, not only the one for its page. HelloShard never starts this without asking, because a network could claim to need a sign-in just to see your lookups. If secure DNS is blocked, HelloShard checks it every few seconds. The temporary permission ends when secure DNS starts working, your desktop reports that you are online, HelloShard detects a different network or a wake from sleep, or ten minutes pass. **Turn On Now** ends it immediately. This restores your usual DNS settings for new lookups, including connection retries. It cannot recall queries already sent.

If the computer sleeps during sign-in, choose **Sign In to Wi-Fi…** again after waking. While a previously identified router is unavailable, HelloShard uses your usual DNS settings. Where it cannot identify the router, as on IPv6-only networks and mobile data, any change of the connection ends the permission, even on the same network; choose **Sign In to Wi-Fi…** again. Two networks can still look alike in rare cases. If you switch networks during sign-in, choose **Turn On Now** before switching.

If nothing is offered, your desktop may not check for sign-in pages. Choose **Sign In to Wi-Fi…** in the main menu instead. The page it opens is `http://neverssl.com`, a site made for this, which the network replaces with its own. HelloShard itself never contacts that site. To notice that secure DNS works again, it looks up `example.com`.

## Privacy

- **Local access.** HelloShard listens on `127.0.0.1`. Other programs on the same computer can use this port while the proxy is on, including programs running under other accounts. The proxy does not authenticate individual users.
- **Activity.** The app keeps recent entries in memory. They can include site names, IP addresses, ports and times. Since 2.16, HTTP request paths and queries and custom resolver paths and queries are omitted from Activity. This also applies to detailed entries and text copied from the list. Review copied text before sharing. Earlier copies may still be in clipboard history.
- **Saved data.** Settings include the full custom resolver URL, which may identify your account. The skip list and remembered methods can contain site names. These files use account permissions and store plain text. Keep backups and screenshots of Settings private. Use **Forget** under **Remembered sites** to clear learned methods.
- **DNS.** The resolver sees the names it looks up. See [Find what works](#find-what-works) for the separate system DNS comparison. [Signing in to a Wi-Fi network](#signing-in-to-a-wi-fi-network) uses the network’s own DNS, after you agree.
- **Updates.** The optional version check contacts GitHub over HTTPS. GitHub receives the connection IP address and a HelloShard user agent. The request excludes your Activity and settings. APT checks for packages separately.

## Limits

- **It is not a VPN.** It does not hide your IP address or add encryption.
- **It will not beat every filter.** It helps against filters that read the site name from the first packets. Splitting cannot help if all available addresses are blocked, the filter reassembles the whole handshake, or the network cuts connections off after a certain amount of data. A connection test cannot prove which filter, if any, is involved.
- **Only apps that use the GNOME proxy settings are covered.** Some apps ignore them or have their own.
- **It does not work through another proxy.** Some company and school networks only let you out through their own. There, sites do not open while HelloShard is on.
- **On an IPv6-only network, sites that have only an IPv4 address do not open while Secure DNS is on.** Such a network reaches them through addresses that its own DNS makes up, which secure DNS does not know. This is rare on a desktop, and so far only simulated. If you accept that the network can read and alter your lookups, turn Secure DNS off there.
- **Browsers stop encrypting site names themselves.** Some sites, many of them behind Cloudflare, support Encrypted Client Hello, which hides the name completely. Chromium and Firefox use it when they look up a site themselves, but not through a proxy, where HelloShard does the lookup. Splitting hides the name only from filters that do not put it back together. If such a site opens without HelloShard, let it [skip HelloShard](#sites-that-skip-helloshard).
- **Many tabs can wait for each other.** Chrome and other Chromium browsers open at most 32 connections through a proxy by default. If many tabs hold connections open, new pages may wait.
- **HelloShard serves 256 connections at a time.** When all are taken and another arrives, it ends the one that has been silent the longest, if that is at least a minute.
- **HTTP/3 and other UDP traffic, such as most voice and video calls, does not pass through it.** Browsers use HTTP/2 or HTTP/1.1 with a proxy instead.
- **Only Ubuntu 24.04 and 26.04 with GNOME are tested.** On Ubuntu 26.10, only the Quick Settings toggle is. Avoid it where an administrator manages your proxy settings.

Rules about getting around network filters differ by place and by network. Check the ones that apply to you.

## Troubleshooting

**A site is still blocked.** Press **Site Still Blocked?** on Home and test the site. With Automatic, HelloShard remembers the method that works; with another method, switch to the one it suggests. Then restart the browser. See the [results guide](#find-what-works) for the next step.

**No site opens while HelloShard is on, but they do when it is off.** If Activity says that your own proxy setting is paused, your network may only let you out through that proxy. HelloShard cannot be used there.

**Pages start to load and then stop.** If Activity says that a connection stopped partway, the site answered but the rest was lost on the way. Your network may be cutting connections off. No method in HelloShard is known to get past that.

**"No method gets through", but only for some sites.** The site may be down, or your DNS service may send it somewhere else. Some services block ads on sites such as YouTube by leading the site through servers in another country. That can be slower, and those servers may refuse some connections, whatever HelloShard does. If you use a custom resolver, turn off its ad blocking for that site and try again after a few minutes.

**Updates do not arrive.** APT does not use GNOME's proxy, so it cannot get HelloShard's updates where GitHub is blocked. Turn the proxy on and send APT through it, using the port from Settings:

```sh
sudo apt -o Acquire::https::Proxy=http://127.0.0.1:8881 update
sudo apt -o Acquire::https::Proxy=http://127.0.0.1:8881 install --only-upgrade helloshard-linux
```

**"Secure DNS cannot be reached."** Check that you are online. Check the resolver address and try again later. The resolver may be unavailable or the network may be interfering. Try a custom resolver, or allow ordinary DNS as a backup if you accept that your network can read and alter lookups.

**A hotel or café sign-in page does not open.** Choose **Sign In to Wi-Fi…** in the main menu. See [Signing in to a Wi-Fi network](#signing-in-to-a-wi-fi-network).

**Reporting a problem.** Choose **Settings → Troubleshooting → Copy diagnostics**. While connected, the report describes the running configuration, flags changes waiting for a restart, and checks whether both GNOME HTTP and HTTPS settings point to HelloShard. It includes connection totals and counts of problems seen since launch. For problems after sleep or a network change, it also shows how long the proxy has been running, awake and asleep, how many secure DNS lookups were answered or failed (attempts without any network are not counted), how quickly they were answered, how long secure DNS took to answer again after a wake or a network change, whether your router can be identified, how often the network changed or the computer woke up, and how many connections that ended. That recovery time starts with the first lookup that has a network, and lasts until secure DNS answers, so a long internet outage counts too. The memory, threads and open files HelloShard uses are there to spot growth over days of use: now, at most since launch, and ten minutes after launch, with the connections open then. Memory that Linux moved to swap is included, and named if there is any. Peaks shorter than a second can be missed. Each kind of problem shows how often it happened, how many sites it concerned, how often the worst of them (up to 1,000 sites), and how long ago it last happened. It omits site names, proxy addresses, resolver URLs and anything that identifies your network. Activity lines can contain private information. Review them before sharing.

**"Port is already in use."** Choose another port in Settings, such as 8882.

**"GNOME proxy settings changed"** Another app, often a VPN or a second proxy, took over. Press **Use HelloShard** to take it back.

**No internet after a crash.** Reopen HelloShard to retry recovery. With the deb, you can also run `helloshard --recover` while the app is closed. If HelloShard reports an invalid recovery file, it leaves the settings alone. Check **Settings → Network → Proxy** and restore your previous configuration there. If you normally use no proxy, choose **Off**. Keep the recovery file private because it can contain proxy addresses and site exceptions.

## What it changes on your computer

While on, HelloShard sets your user's GNOME HTTP and HTTPS proxy to its own address, empties the FTP and SOCKS proxy, and adds its exceptions to GNOME's list of hosts that skip the proxy. It empties those two because it serves neither, and because GNOME's manual proxy mode would otherwise send some traffic, such as Firefox's WebSockets, to whatever proxy another program left there. It first records the old values. When you turn it off, quit, or log out, it puts back each one that nothing else has changed since. A different proxy that you set up in GNOME's settings meanwhile stays on.

If GNOME was already using a proxy, entered by hand or set to **Automatic**, HelloShard pauses it and says so on Home and in Activity. HelloShard connects directly, not through that proxy. Your setting returns when you turn HelloShard off.

While the proxy is on, a helper waits for HelloShard to exit. If the app crashes, the helper tries to restore your previous settings immediately. It needs no administrator privileges and makes no network requests. On a clean stop it exits after restoration.

If both processes stop together, for example during a power loss or sandbox shutdown, recovery waits until HelloShard next starts or its login task runs. The deb installs that task automatically. If GNOME cannot confirm a change during restoration, HelloShard keeps the recovery file for another attempt.

It also installs the [Quick Settings toggle](#quick-settings-toggle), which stays off until you turn it on:

| Location | Contents |
| --- | --- |
| `/usr/share/gnome-shell/extensions/helloshard@spiderx09.github.io/` | The toggle, a GNOME Shell extension, and its translations |

It also adds HelloShard's apt repository, so updates arrive with your other software updates:

| Location | Contents |
| --- | --- |
| `/etc/apt/sources.list.d/helloshard.sources` | Where updates come from: the [`apt` release](https://github.com/SpiderX09/HelloShard/releases/tag/apt) on GitHub |
| `/usr/share/keyrings/helloshard-archive-keyring.asc` | The key that signs the repository. apt accepts nothing from the repository that this key did not sign. |

To stop updates from the repository, delete the sources file. Later versions of the package will not add it back. `sudo apt purge helloshard-linux` removes both files.

### Upgrading and removing HelloShard

Quit and reopen the app after installing an update. An existing session can still be running the old code. Log out and back in to refresh the deb’s Quick Settings extension.

Before uninstalling either package, turn off the proxy and quit HelloShard. If you use **Turn on at login** or custom app launchers, disable or remove them in Settings first. Package removal does not clean up your personal settings.

Starting with 2.21, `sudo apt remove helloshard-linux` sets the source aside as `/etc/apt/sources.list.d/.helloshard.sources.removed` so APT stops using it when the key is removed. Reinstalling the deb restores it, including local edits. A source you deleted stays deleted. To discard the package configuration too, use `sudo apt purge helloshard-linux`. Installing after a purge starts with the default source again.

Your settings:

| Location | Contents |
| --- | --- |
| `~/.config/sniper/` | Your settings and the sites that skip HelloShard |
| `~/.config/autostart/` | The login entry, `io.github.SpiderX09.HelloShard.Login.desktop`, if **Turn on at login** is on |
| `~/.local/state/sniper/` | Proxy values to restore, and the sites Automatic remembers |

The folder names come from the app's earlier name. They stay the same so that upgrades keep your settings.

### The Flatpak

The Flatpak runs in a sandbox, with these permissions beyond a window and the network:

- **Your GNOME settings** (dconf), because pointing GNOME's proxy at HelloShard and back is what the app is for.
- **`~/.local/state/sniper/`**, the same folder the deb uses. The two share one lock, so they never run at once, and one record of the proxy values to restore.

Its settings are in `~/.var/app/io.github.SpiderX09.HelloShard/config/sniper/`, apart from the deb's. It cannot add login entries itself: the first time the proxy runs, and when you turn on **Turn on at login**, it asks GNOME for one, through the desktop's Background permission. That one entry turns the proxy on at login if you chose that, and otherwise only restores proxy values after a crash. You can see and revoke it in GNOME Settings, under Apps. GNOME keeps it in `~/.config/autostart/io.github.SpiderX09.HelloShard.desktop`; the deb never changes that file.

## Source layout

| Path | Purpose |
| --- | --- |
| `src/helloshard/ui.py`, `style.css` | The GTK interface: the app, its window, Home, and starting and stopping |
| `src/helloshard/ui_activity.py`, `ui_settings.py` | The Activity and Settings pages |
| `src/helloshard/ui_skiplist.py`, `ui_apps.py` | The parts of Settings for sites that skip HelloShard and apps that ignore the proxy |
| `src/helloshard/ui_finder.py` | The Find What Works dialog |
| `src/helloshard/ui_network.py` | Following network changes, Wi-Fi sign-in and GNOME's proxy settings |
| `src/helloshard/widgets.py` | What these files share |
| `src/helloshard/app.py` | Startup and command-line options |
| `src/helloshard/memory.py` | Giving freed memory back to the system |
| `src/helloshard/server.py` | The listening server and session lifecycle |
| `src/helloshard/activity.py` | Bounded Activity buffer shared by proxy workers and the window |
| `src/helloshard/events.py` | Every message Activity can show, marked for translation |
| `src/helloshard/problems.py` | The kinds of problem that diagnostics count, apart from their wording |
| `src/helloshard/proxy.py` | One connection: parsing, splitting, relaying |
| `src/helloshard/shaping.py` | The ways to split a ClientHello |
| `src/helloshard/finder.py` | Find what works: testing each method against a site |
| `src/helloshard/dns.py` | Name lookups: whom to ask, in which order, and when to stop |
| `src/helloshard/dns_secure.py`, `dns_plain.py` | Asking secure DNS, and the ordinary DNS behind it if you allow that |
| `src/helloshard/dns_message.py` | DNS questions and answers as packets |
| `src/helloshard/dns_rules.py` | Local names, and answers that are refused: blocked sites and private addresses |
| `src/helloshard/dns_state.py` | What lookups remember until the network changes, and their counts for diagnostics |
| `src/helloshard/routes.py` | Whether this computer has a way out, for IPv4 and IPv6 apart |
| `src/helloshard/signin.py` | Ordinary DNS while you sign in to a Wi-Fi network |
| `src/helloshard/doh.py` | Secure DNS transport and connection reuse |
| `src/helloshard/autostart.py`, `updates.py`, `diagnostics.py` | Turn on at login, update check, bug report details |
| `packaging/shell-extension/`, `src/helloshard/shellext.py` | The Quick Settings toggle, and its text for translation |
| `src/helloshard/apps.py` | Opening apps that ignore the proxy through HelloShard |
| `src/helloshard/learned.py`, `networks.py` | The sites Automatic remembers, and which network they belong to |
| `src/helloshard/records.py` | Noticing a connection that is cut off partway |
| `src/helloshard/skiplist.py` | Sites that skip HelloShard |
| `src/helloshard/linuxproxy.py`, `src/watch_proxy.py` | Saving, verifying and restoring GNOME proxy settings after a stop or crash |
| `src/helloshard/i18n.py`, `po/` | Translations |
| `packaging/` | The Debian package, icons, desktop entry and app description (metainfo) |
| `packaging/flatpak/` | The Flatpak manifest |
| `packaging/flathub/` | Turns that manifest into the form Flathub's linter checks in CI. HelloShard is not on Flathub. |
| `packaging/translations.py` | Keeping the translation files up to date |
| `packaging/apt/` | The apt repository: builder, signing key, sources file |
| `packaging/verify-release.sh` | Checks a release after it is published |
| `tests/` | Automated tests; `flatpak_test.sh` checks the installed Flatpak from outside its sandbox, and `shell_toggle_test.sh` clicks the Quick Settings toggle in a hidden GNOME Shell |

## Testing long connections

Run `python3 tests/endurance.py` from the source directory. The test uses
loopback sockets and a private configuration, with desktop proxy changes
stubbed out. It keeps one tunnel open during bursts of two-way transfers,
clears network caches between bursts and stops the proxy with the tunnel
still open. It checks the data and waits for threads, file descriptors and
active connection counts to return to their starting values after each cycle.

For a longer run, use `python3 tests/endurance.py --cycles 1 --rounds 3600 --pause 2`.
The pauses alone take two hours. Each worker sends and receives four 32 KiB
blocks per round by default. The printed CPU time and resident memory include
the local test clients and servers. This test does not contact public sites,
perform DNS lookups or change the computer’s network or power state.

## Testing network changes

Run `python3 tests/transitions.py` from the source directory on Linux with
iproute2, PyGObject, unprivileged network namespaces and the `sch_netem` kernel
module available. The test
creates a private network, takes IPv4 offline and back online, then switches
to IPv6. It checks that the desktop network monitor reports the changes and
that only sockets with a lost address close. It also checks that the permission
for a Wi-Fi sign-in does not move to another network, and that public names
cannot lead to nearby devices, and that a download survives a link that
drops everything for a few seconds. It leaves the host’s routes,
Wi-Fi and power state alone. The automated wake tests simulate elapsed sleep.

Run `python3 tests/network_replay.py` to replay sleeps and switches between
cable, Wi-Fi and a phone's hotspot that caused trouble before, with their real
timing, in private networks of their own. It also needs `openssl`, and takes
about half a minute. It checks that diagnostics count only real changes of
network, that a switch makes no lookup fail or wait for a network that is gone,
that a connection does not wait for a network that another one has replaced,
and that lookups do not pile up while the network keeps changing. Add the path
of another copy's `src` folder to test that version instead.

## Translations

HelloShard follows your desktop's language, or the one chosen in **Settings → Language**. It is available in English, German and Russian. The German and Russian translations have not yet been checked by native speakers; corrections are welcome in [Issues](https://github.com/SpiderX09/HelloShard/issues) or as a pull request.

The chosen language also applies to GTK's own texts in HelloShard's window. Apps opened through HelloShard keep your desktop's language. The choice is kept in `~/.config/sniper/language.json`.

Activity follows the language too. **Detailed activity**, **Copy Log** and **Copy diagnostics** stay in English, so bug reports read the same for everyone. Some reasons that come from the system, such as in “Could not start”, may be in another language than the rest.

Each language is one file in `src/helloshard/po/`, in the standard gettext `.po` format that editors such as Poedit and GNOME Translation Editor open. To add one, for example French:

```sh
python3 packaging/translations.py new fr          # creates src/helloshard/po/fr.po
python3 packaging/translations.py status          # how much is translated
python3 packaging/translations.py check           # finds mistakes; the tests run it too
```

Keep each `{placeholder}` exactly as it is, and keep the `_` in menu texts such as `_Cancel` before the letter that should be the keyboard shortcut. Also add the language's name, written in that language, to `NAMES` in `src/helloshard/i18n.py`, for the Language setting. Texts you leave empty appear in English. To try the app in a language without changing your desktop, run `LANGUAGE=fr python3 src/run_helloshard.py`, with **Settings → Language** on **Same as the system**.

When you change interface text in the code, run `python3 packaging/translations.py update` to refresh the template and every language file.

## Making a release

1. Set the new version in `src/helloshard/__init__.py`, `packaging/debian/control`, the README's install steps, `CHANGELOG.md` and the releases in `packaging/io.github.SpiderX09.HelloShard.metainfo.xml`.
2. Once the change is on `main` and its tests pass, push a tag: `git tag v2.33.1 && git push origin v2.33.1`.
3. When its tests have passed, open the run on GitHub's **Actions** page and choose **Review deployments → release → Approve and deploy**. Nothing is published before that. After **Reject**, or 30 days without an answer, nothing is published.

GitHub tests the tag and builds the Flatpak. After the approval it builds the package, signs the apt repository, publishes the release and updates the apt repository. The repository lives in a release named `apt`, a prerelease that is never marked latest, because networks that block GitHub Pages usually still allow GitHub release downloads. A copy also goes to GitHub Pages for 2.2.0, which pointed there. The repository is signed with the key in the `APT_SIGNING_KEY` secret. Its public half is `packaging/apt/helloshard-archive-keyring.asc`, which the package installs. If the two do not match, the release stops before anything is published.

The secret belongs to the environment `release` (**Settings → Environments**), not to the repository: there, only a run that was approved can read it. The environment needs a required reviewer and the tag rule `v*.*.*`. If the environment is missing, GitHub creates an empty one without rules. The release then stops because it has no key, unless the repository itself has a secret of that name, so keep none there.

At the end, `packaging/verify-release.sh` checks what was published, the way users get it: the checksums, that the deb and the Flatpak contain the code of the tag, and that apt accepts the signature and gets the same deb from both places. If this last job fails, the release is already public, so look into it at once. To check a release yourself, run `bash packaging/verify-release.sh 2.33.1`.

A lost signing key cannot simply be replaced: installed copies trust only the old one. A new key has to ship in a release signed with the old key first.
