# Changelog

This file records changes to the Linux port. It does not repeat the upstream
Windows application's release notes. See the [upstream SNIper project](https://github.com/Reuzola/SNIper)
for its history. The Linux application has been rebranded from SNIper to
HelloShard; saved preferences and proxy recovery files retain their old paths
to keep existing installations working.

## 2.34.0 — 2027-01-02

### Fixed

- **HelloShard says when it pauses a proxy of your own.** If GNOME was already
  using a proxy that you or your company had entered, HelloShard took its place
  without a word, and on a network that needs that proxy no site opened. The same
  went for **Automatic** without an address. Home and Activity now say so. As
  before, your setting returns when you turn HelloShard off.

### Changed

- **Pages that need many new names at once start sooner.** Each secure DNS lookup
  that found no free connection waited for a new one, which takes four round
  trips. It now takes a connection that another lookup is done with if that is
  ready first, and HelloShard keeps up to 12 of them for the next page, not 4.
  Right after a pause nothing changes.
- **Copy diagnostics** counts memory that Linux moved to swap, and says how much
  that is. Before, HelloShard seemed to use less memory when part of it had only
  been moved to the disk.
- The code that looks names up is split into smaller files. It works as before.

### Project

- GitHub's build steps use their current versions, as the old ones needed a
  version of Node.js that is no longer supported. The tests also pass on a
  computer that has one of their made-up addresses, and unused code is gone.
- A release is published only after the maintainer has approved it on GitHub. The
  key that signs updates cannot be read without that approval, and a wrong key
  stops a release before anything is published.
- The guide says that HelloShard does not work through another proxy, and that
  sites without IPv6 do not open on IPv6-only networks while Secure DNS is on.
- The commands in the README's installation steps find your downloads folder in
  every language. Before, they failed where it is not called "Downloads".
- The README says what is tested, how much the Flatpak downloads, that the Quick
  Settings toggle is off at first, and that an AI assistant writes the code. The
  notes of a release say which file to choose.

## 2.33.1 — 2026-12-31

### Fixed

- **HelloShard holds on to less memory after a long session.** Memory that
  finished connections had freed stayed reserved inside the process. HelloShard
  now returns it to the system every five minutes.
- **A download no longer hangs for two minutes when a better network comes
  back.** After you plugged in a cable while a phone's hotspot stayed connected,
  what had started over the hotspot waited for replies that could not come. HelloShard
  now ends such connections at once, so apps can start them again. The same goes
  for connections from before a VPN took over. Changing between cable and Wi-Fi
  at the same router leaves them open.

## 2.33.0 — 2026-12-27

This release also contains the work prepared as 2.30.0, 2.31.0 and 2.32.0,
which were not published separately.

### Fixed

- **HelloShard uses less memory over a long session.** The hidden **Activity**
  list kept growing while HelloShard ran in the background. The list is now built
  when you first open Activity, and a connection's menu when you first open it.
  Everything is still recorded, up to 2,000 rows.
- **Automatic** stops as soon as the app that asked for a site gives up. It used to
  go on for up to ten seconds, report that no method gets through, and give
  that site shorter waits next time.
- **Automatic** no longer learns or avoids a method when a connection cannot show
  which method helped, such as one with no readable site name. This protects
  what it remembers for other sites. Activity reports such a retry or
  failure without naming a method.

### Changed

- **Copy diagnostics** shows how many rows Activity holds and whether it is full,
  without including any of them.
- **Home** does not update its statistics while the window is hidden. They are up to date
  when you open it again.
- After a busy time in the background, **Activity** may take a moment to appear. If
  you left it scrolled back, it keeps your place.

## 2.29.2 — 2026-12-26

### Fixed

- **"No method gets through"** also appeared when a site refused a further
  connection, or time ran out before every method had its turn. Activity and
  **Copy diagnostics** now say which of these it was, and only a site that every
  method was tried on gets shorter waits next time.
- A refused extra attempt is no longer reported as an error when the page opened
  anyway.
- **A lookup that failed just as the network came back** is tried again, instead
  of blaming secure DNS.
- **Copy diagnostics** counted the end of a Wi-Fi sign-in, and small changes such
  as a new network interface, as a recovery of secure DNS. Once there
  are over 1,000 sites, it no longer counts the worst one, as that could be
  another.

### Added

- **Copy diagnostics** shows when secure DNS has not answered again yet, and how
  many connections were open ten minutes after launch.

## 2.29.1 — 2026-12-26

### Added

- **Copy diagnostics** says how many sites each kind of problem concerned, and
  how often the worst of them, but never which ones. This tells one broken
  server from a wider problem.

## 2.29.0 — 2026-12-26

### Added

- **Copy diagnostics** now says how quickly secure DNS answers, and how long it
  took to answer again after a wake or a network change.
- It shows the most memory, threads, open files and connections in use at once,
  and what HelloShard used ten minutes after launch, so one report is enough to
  see growth.
- Each kind of problem says how long ago it last happened.

### Changed

- **Copy diagnostics** tells time awake from time asleep. After a long sleep,
  "Running for: 23 min" was easy to misread.

### Internal

- The sleeps and network switches that caused trouble in 2.28.0 to 2.28.2 are
  replayed on every change to the code.
- Every release is checked after publishing, the way users get it.

## 2.28.3 — 2026-12-26

### Fixed

- **While the network kept changing,** lookups cut short in 2.28.2 went on
  unseen for some seconds, each with its own thread and open file. On a busy
  computer hundreds could pile up. They now end at once.
- Looking up the address of a custom secure DNS service now has a time limit.

## 2.28.2 — 2026-12-26

### Fixed

- **Pages opened during a network switch** could still fail in 2.28.1 when a
  lookup was stuck on the old network, or the new network's own DNS took seconds
  to answer. Stuck lookups are now dropped at once, and a custom secure DNS
  service is reached at the address that last worked. Its certificate is checked
  as before.

## 2.28.1 — 2026-12-26

### Fixed

- **Pages opened just after sleep or a network switch** could fail although the
  network was back, because an address lookup was restarted only once. It now
  goes on for as long as a lookup may take.
- **Copy diagnostics** could count your own network as a new one after sleep, or
  when moving between cable and Wi-Fi of the same router.
- **Copy diagnostics** and Activity could count a connection ended by a network
  change more than once.
- **Without a network**, such as just before and after sleep, Activity said that
  secure DNS was unavailable, and **Copy diagnostics** counted each attempt as a
  failed secure DNS lookup. Both now say that there is no network.

## 2.28.0 — 2026-12-26

### Added

- **Activity in German and Russian.** The list now follows HelloShard's
  language. **Copy Log**, **Detailed activity** and **Copy diagnostics** stay in
  English, so bug reports read the same for everyone.
- **Undo** after **Clear Log**.

### Changed

- **Plainer Activity messages.** Less technical wording, and a connection that
  fails now says why, such as no answer in time or connection refused.
- **More consistent translations.** German addresses you the same way
  everywhere, and Russian uses one word for "method".

### Fixed

- **Find What Works** showed the message about a mistyped site name behind its
  own window. It is now inside.
- Screen readers are told when a field needs correcting, and read the keys in
  **Keyboard Shortcuts**.
- **Copy Log** and **Clear Log** are off while there is nothing to copy or clear.
- **Add App…** says so when no app matches the search.

## 2.27.0 — 2026-12-26

Mostly work inside HelloShard, to make later changes safer. It looks and works
as before.

### Fixed

- **Menus in detailed Activity.** HelloShard worked out the site from the text of
  a line. With **Detailed activity** on, an internal message could offer a menu
  for a word that is not a site, while failed and plain HTTP connections had no
  menu.
- **Clearer Activity lines.** With ordinary DNS, a site that does not exist is
  now reported as such, and less common HTTP requests look like any other
  connection.

### Changed

- Every message in Activity now comes from one table instead of being recognised
  by its English text. This prepares for translating Activity.
- The code of the window is split into smaller files.

## 2.26.0 — 2026-12-26

### Fixed

- **Secure DNS could stay down long after an outage.** On networks that block
  most secure DNS servers, HelloShard kept trying the blocked ones first once
  the internet was back. In a simulated 20-minute outage it took over ten
  minutes to recover. It now gives every server a turn and recovers within a
  few lookups.
- **Problems could be miscounted.** **Copy diagnostics** recognised problems by
  the words of a message, so a site's name could change the result. Each problem
  now says what it is.

### Added

- **Copy diagnostics** shows how long the proxy has been running, how many
  secure DNS lookups were answered or failed, how often the network changed or
  the computer woke up, and how much memory, threads and files HelloShard uses.
  It still names no site, address or network.

## 2.25.1 — 2026-12-26

### Privacy

- **Wi-Fi sign-in could stay allowed on another network.** The permission to use
  a network's own DNS ends when you switch networks, but HelloShard could not
  always tell: not on IPv6-only networks, on mobile data, or before the router
  was visible. It now also compares the router's address and your own, and ends
  the permission if they change. You may need to choose **Sign In to Wi-Fi…**
  again.

### Security

- **Sites could reach nearby devices with a public IPv6 address.** HelloShard
  refuses a site name that points into your network, but devices there often
  have public IPv6 addresses too. Those on the same network as your computer are
  now refused, and so are private addresses written in the form IPv6-only
  networks use for IPv4 (`64:ff9b::/96`). If you open your own device by such a
  name, add it to **Sites that skip HelloShard**.

## 2.25.0 — 2026-12-25

- After sleep, the first secure lookup can refresh DNS before the window
  notices the computer has woken up. Old answers no longer carry over.
- Automatic ignores late successes and failures from a previous connection.
  A network switch could previously teach it the wrong method for a site.
- Find What Works asks you to test again if the connection changes during
  a test or before you apply a suggested method.
- Added an isolated test for outages, reconnects and switching from IPv4 to IPv6.

## 2.24.5 — 2026-12-25

### Privacy

- Temporary use of network DNS for Wi-Fi sign-in now ends on detected wake
  or after ten minutes, even if a secure DNS check is slow. If you still
  need to sign in after waking, open **Sign In to Wi-Fi…** again.
- HelloShard checks the network before using this permission, including
  when Automatic retries a connection. A retry could previously keep
  using ordinary DNS after sign-in ended.

## 2.24.4 — 2026-12-25

### Fixed

- **Some sites stayed blocked with every method.** A few sites, such as
  Microsoft's sign-in page, ask the browser to send its ClientHello again.
  HelloShard split only the first one, so a filter could read the site's name in
  the second. Both are now split, also in **Find What Works** and secure DNS.
- **Automatic could remember a method too early** for such a site, before the
  browser had accepted its certificate.

### Changed

- **Less work per connection.** Checking whether a site skips HelloShard is
  faster, above all with a long list.

## 2.24.3 — 2026-12-25

### Security

- **Sites could reach Tailscale devices and your own public address.** HelloShard
  refuses a site name that points into your network, but missed the addresses
  Tailscale and some internet providers use (`100.64.0.0/10`), and your
  computer's own public address. If you open your own device or server by such a
  name, add it to **Sites that skip HelloShard**.

## 2.24.2 — 2026-12-25

### Security

- **Sites could reach your own computer.** HelloShard refuses a site name that
  points to your computer, but missed `0.0.0.0` listed as a further address, and
  its IPv6 form `::ffff:0.0.0.0`. A malicious page could use this to talk to
  programs running on your computer.

### Changed

- **Automatic is faster on busy pages.** It searched every site it remembers on
  each new connection, which held up the others and got slower over time.

## 2.24.1 — 2026-12-25

### Fixed

- **A proxy you set up while HelloShard is on** was switched off when HelloShard
  stopped. It now stays on.
- **"Secure DNS cannot be reached"** could appear for no reason: links to site
  names that cannot exist counted as failed lookups.
- **Downloads over plain HTTP** were cut short when an app sent its next request
  before the first reply had finished. Addresses with unusual characters now
  reach the site unchanged.
- **Names such as почта.рф or münchen.de** were refused by Find What Works and
  by the list of sites that skip HelloShard. That list now also takes an
  address with `?` or `#` straight after the name.
- **Language.** Going back to "Same as the system" and pressing Restart Now kept
  the old language.
- **An app that cannot start** through HelloShard failed silently. A
  notification now says why. Launchers with an option such as `--uri=%u` no
  longer pass that text on to the app.
- **Activity** offered to skip a site called "method", and could shorten an
  IPv6 address when adding it to the list.
- A site was reported as added to the list even when it could not be saved.
- Pressing Ctrl+T several times opened several Find What Works windows.
- A proxy that failed while starting could be shown as on.
- The source launcher did not work from a folder with a space in its name.

## 2.24.0 — 2026-12-25

### Security

- **Names that lead into your own network.** A public site name could point at
  your computer, your router or another device at home, and a hostile page
  could use that to reach it. HelloShard no longer opens such names. If you run
  a home server under a public name, let it skip HelloShard.
- **Apps opened through HelloShard** trusted whatever program was listening on
  its port. Their launchers now ask HelloShard itself where the proxy is.

### Fixed

- **Automatic** kept using a method that a filter answered with a certificate
  of its own, or cut off right after the first reply. It now starts with
  another method the next time, so reloading the page can help.
- After you changed the port without restarting the proxy, app launchers waited
  15 seconds and then gave up silently. They now use the port in use, and a
  notification says when an app could not be opened.
- With all 256 connections taken by idle ones, new ones waited without end. The
  one silent the longest, for a minute or more, now makes room.

### Added

- **Test a site from Activity.** The menu beside a connection can open **Find
  What Works** with the site filled in.
- The guide now says that browsers do not use Encrypted Client Hello through
  the proxy, and that Chromium browsers open at most 32 connections through one.

### Changed

- **Piece size** and **Port** moved to **Advanced** in Settings.

## 2.23.0 — 2026-12-25

### Added

- **Wi-Fi sign-in pages.** The sign-in page of a hotel or café could not open
  while the proxy was on, because such networks block secure DNS until you have
  signed in. HelloShard now notices these networks and offers to open the page.
  After you agree, it uses the network's own DNS until secure DNS works again,
  for ten minutes at most. **Sign In to Wi-Fi…** in the main menu does the same
  where the desktop does not report such networks.

### Changed

- On such a network, HelloShard no longer suggests changing your DNS settings.

## 2.22.1 — 2026-12-24

### Fixed

- **Find What Works** opened up to seven connections to a site at once. Some
  filters are reported to freeze a site for two minutes after that, so the
  test could cause the failure it reported. Connections now start half a
  second apart.
- Activity also says when a connection stopped partway if it was closed rather
  than reset, or was reset while the browser was sending. It stays quiet when
  the browser itself left.
- **Automatic** remembered any reply that looked like the start of a secure
  connection, also from a block page. It now waits until the browser has
  accepted the site's certificate and the site has replied again.

### Performance

- **Automatic** starts new addresses of a site with the method that works for
  its other addresses, and new sites with the one that works for several others
  on the same network. Before, each could wait 2.5 seconds for Name split.

### Project

- Fixed a test that failed at random on slow computers.

## 2.22.0 — 2026-12-24

### Fixed

- **Find What Works** called a site working as soon as it replied. Some
  networks let a connection begin and then cut it off after a few packets, so
  the page never loaded. The test now downloads the start of the page, follows
  redirects within the site, and says when the connection was cut off. The
  methods here may not get past such a network, and the result says that too.
- Activity says when a connection stops partway.
- When a site denies the test, as Wikipedia does, Find What Works now says that
  the site was reached and may only be refusing automated requests.
- With **Automatic**, a site that never answers held each connection for 24
  seconds, every time. All methods now share ten seconds, and the site gets
  three for the next minute. A slow site can still answer an earlier method
  while the next one is tried.
- The update check goes through HelloShard while the proxy is on, so it works
  where GitHub is blocked. When it fails, Settings says so, and it is repeated
  when you turn the proxy on. The guide explains how to do the same for APT.

### Changed

- Automatic remembers methods separately for each network, and forgets those
  not used for 30 days. Sites it already knows are kept.

### Project

- The test that checks real packets on a slow link was skipped in GitHub's
  tests. It now has its own job, which fails if it cannot run.
- GitHub Actions are pinned to exact commits.
- Added a security policy.

## 2.21.2 — 2026-12-24

### Fixed

- **Small pieces** did not split the site’s name on real networks. After the
  first ten pieces, Linux joined the rest into one packet with the whole name
  in it. The name is now always cut, also with large piece sizes and for the
  name of a custom resolver. The first pieces are sent as before.
- A name that your DNS service blocks by answering `0.0.0.0` was looked for on
  your own computer. HelloShard now refuses it, and Activity says why.
- A site with broken DNS records took over five seconds to fail, every time,
  and could bring up the warning that secure DNS cannot be reached. It now
  fails sooner, without the warning, and ordinary DNS never overrides it.
- After you switch networks, connections from the old one end at once. Before,
  they could hang for about 15 minutes while sent data went unanswered.
- A custom resolver works when the first of its addresses does not answer.
- In Activity, the icon, count and time line up with the first line of text.

### Performance

- Secure DNS keeps up to four connections for 45 seconds, instead of one for
  ten, so pages opened later need fewer handshakes.
- When a built-in DNS server is blocked, one lookup checks on it now and then.
  Before, all lookups waited for it again every two minutes.

## 2.21.1 — 2026-12-21

- Small messages that a site sends one after another now reach the browser
  at once. Before, the second could wait about 40 milliseconds inside
  HelloShard.

## 2.21.0 — 2026-12-21

- Removing the deb now disables its APT source when the signing key is
  removed. Reinstalling restores local edits and respects a deleted source.
  Purging clears the saved source.
- Added upgrade checks for historical Debian and Flatpak packages, including
  a live tunnel and recovery of an older Debian session.

## 2.20.0 — 2026-12-21

- Quick Settings shows when the proxy is starting or stopping and ignores
  extra clicks during those changes. An off request no longer launches
  HelloShard if it has just exited.
- Press **Ctrl+H** to hide the window while the proxy is on. Open
  HelloShard again to return. Stopping from Quick Settings dismisses
  the window’s Keep Running prompt.
- After upgrading the deb, log out and back in to refresh the GNOME Shell
  extension.

## 2.19.0 — 2026-12-21

- Find What Works distinguishes connection, TLS and HTTP timeouts. It
  explains failed secure DNS lookups and HTTP 405 responses.
- When one unsplit request is denied and the other succeeds, the summary
  shows both status codes. A rate limit on any attempt pauses method
  recommendations and learning for that test.

## 2.18.0 — 2026-12-21

- When one side of a tunnel finishes sending, a stalled read or write on
  the other side can no longer hold a connection slot indefinitely. The
  two-minute idle timeout still resets as data flows.
- Added a local endurance test for concurrent transfers, long connections
  and repeated proxy restarts.

## 2.17.0 — 2026-12-21

- Long transfers through a tunnel can now receive a delayed final reply.
  When one side finishes sending, the other gets the full two-minute idle
  timeout. Further data resets that timer.

## 2.16.1 — 2026-12-21

- Find What Works uses the running proxy’s settings even when edits are
  waiting for a restart. A pending change to Automatic no longer causes
  the test to remember a method early.
- Results identify which method received a reply from the home address.
  Check the specific page, sign-in or media in your browser.

## 2.16.0 — 2026-12-20

- Activity omits HTTP request paths and queries and custom DNS profile URLs,
  including in detailed logs and copied entries. Site names can still appear.
- Home shows the resolver host and optional port without profile parameters.
- The proxy rejects destinations containing embedded credentials.
- Settings and the guide explain when GitHub update checks run.

## 2.15.1 — 2026-12-20

- Find What Works gives keyboard focus to the progress message and then
  the result, so Orca can read the verdict and explanation. If you move
  focus during a test, it stays where you put it.

## 2.15.0 — 2026-12-20

- Open **Keyboard Shortcuts** from the main menu or press Ctrl+? or Ctrl+/.
- Keyboard focus is easier to see on the power button. Icon buttons and
  search fields have accessible names. Activity rows include severity,
  repeat count and time for screen readers.
- Narrow windows stack connection statistics. Long button labels wrap
  so larger text fits better in English, German and Russian.

## 2.14.0 — 2026-12-20

### Connection diagnostics

- Find What Works shows HTTP status codes and explains access denials, rate limits and server errors. It no longer treats every HTTP response as a successful test.
- Connection failures and rejected certificates now have more precise explanations. The test describes its system DNS comparison before you run it.
- Copy diagnostics reports the active settings, pending restarts, connection counts and GNOME proxy status. Changing Detailed activity no longer changes how errors are counted.
- HelloShard also detects when another app changes only the HTTPS proxy.

## 2.13.0 — 2026-12-20

### Crash recovery

- A helper tries to restore your GNOME proxy settings immediately if HelloShard crashes. If both processes exit, recovery can still run at the next launch or login.
- HelloShard checks the saved settings before changing anything and keeps the recovery file if GNOME fails to confirm a restore.
- An interrupted change to the sites that skip HelloShard no longer leaves the previous exceptions behind.

## 2.12.0 — 2026-12-20

### Activity during busy sessions

- Repeated messages now share a counter before the window processes them, so bursts of identical events take less time to display.
- Pending Activity history has a fixed limit. If the window falls behind, HelloShard keeps the latest messages and reports how many older events it omitted.

## 2.11.0 — 2026-12-20

### Network changes

- HelloShard refreshes DNS and route information when the desktop reports a network change or the computer wakes from sleep. You can keep the proxy running as you move between networks.
- Late DNS replies from the previous network can no longer replace fresh answers. HelloShard retries interrupted lookups once.

## 2.10.0 — 2026-12-19

### Connection recovery

- When a site has several addresses, HelloShard can try another one immediately after a connection failure or after 250 milliseconds if the first attempt is still waiting.
- HelloShard can use IPv6 when IPv4 is unreachable. The attempts share a ten-second connection timeout, and only the winning connection receives browser data.

## 2.9.4 — 2026-12-19

### Performance

- Pages that use several new hostnames can start loading sooner. HelloShard reuses a verified DNS-over-HTTPS connection to the same resolver profile for up to ten seconds, saving repeated TLS handshakes.

## 2.9.3 — 2026-12-17

### Fixed

- **Discord's QR code login loaded forever in Firefox while HelloShard was
  on.** HelloShard switched GNOME to its manual proxy mode but set only the
  HTTP and HTTPS proxy. A SOCKS proxy left in GNOME's settings by another
  program became live too, and Firefox sends WebSockets such as Discord's
  QR login there; with that program gone, they failed. HelloShard now empties
  the SOCKS and FTP proxy while on, and puts them back when turned off.
  WebSockets now go through HelloShard, like the rest of the page.

## 2.9.2 — 2026-12-13

### Fixed

- **Quick Settings toggle on GNOME 51,** as in Ubuntu 26.10. It was marked
  as not supporting that version.
- **A click on the toggle just as HelloShard was starting** only brought up
  its window, without turning the proxy on.

### Changed

- **The toggle is now tested automatically,** on every change, in a hidden
  GNOME Shell on Ubuntu 24.04, 26.04 and 26.10 (GNOME 46, 50 and 51), in
  English, German and Russian.

## 2.9.1 — 2026-12-12

### Fixed

- **About window.** It no longer says HelloShard splits connections into
  small pieces, which has not been the default since Automatic in 2.6.
- **Guide.** "What it changes on your computer" lists the Quick Settings
  toggle's files.

## 2.9.0 — 2026-12-12

### New

- **Quick Settings toggle.** The deb adds a HelloShard toggle to GNOME's
  menu at the top right. It turns the proxy on and off without opening the
  window, starting HelloShard in the background if needed, and shows an
  icon in the top bar while the proxy is on. It is a GNOME Shell extension:
  log out and back in after upgrading, then turn it on in the Extensions
  app. See the [guide](docs/guide.md#quick-settings-toggle).

### Changed

- New screenshots, and the app's description in Russian for software
  centres.

## 2.8.1 — 2026-12-12

### Changed

- **The project moved to [github.com/SpiderX09/HelloShard](https://github.com/SpiderX09/HelloShard).**
  Old addresses keep working. The deb moves its update source to the new
  address, unless you edited or deleted that file.

## 2.8.0 — 2026-12-12

### New

- **Russian.** HelloShard is now available in Russian. Like the German
  translation, it has not yet been checked by a native speaker; corrections
  are welcome.
- **Language setting.** In Settings, under App, choose the language
  HelloShard uses instead of following your desktop. **Restart Now** opens
  HelloShard again in that language, and turns the proxy back on if it was
  on. Apps opened through HelloShard keep your desktop's language.

## 2.7.0 — 2026-12-12

### New

- **Sites that skip HelloShard.** In Settings, add sites that should open
  directly, such as your bank or a site that does not work through
  HelloShard. A name covers its subdomains; addresses and networks work too.
  You can also add a site from the menu beside its connections in Activity.
  The list goes into GNOME's own proxy exceptions while the proxy is on, and
  what was there before is put back when it turns off. Apps opened through
  HelloShard get it too.
- **Local network** devices, such as your router, printers and `.local`
  names, skip HelloShard by default.

## 2.6.0 — 2026-12-12

### New

- **Automatic method.** One method rarely suits every site. With Automatic,
  a connection that a filter resets or silences is quietly redone with the
  next method (Name split, then Record split, Small pieces, and Record split
  + pieces), and the method that gets through is remembered for that site.
  Activity shows each change. It is the default for new installs; if you
  chose a method before, it is kept: pick Automatic in Settings to try it.
- **Remembered sites** in Settings shows how many sites need another method,
  and can forget them. The list stays on your computer; diagnostics give the
  count only.
- **Find What Works** with Automatic remembers the method it finds for the
  site, instead of offering to switch every site to it.

## 2.5.0 — 2026-12-12

### New

- **Open apps that ignore the proxy through HelloShard.** Steam, Discord,
  VS Code and other apps that skip GNOME's proxy setting stayed blocked even
  with the proxy on. In Settings, under **Apps That Ignore the Proxy**, add
  an app to get a version of it in your apps menu, such as "Discord
  (HelloShard)". It turns the proxy on if needed and starts the app with the
  proxy handed to it directly, including Chromium's own option for apps built
  on Chromium or Electron. Close the app first if it is already open. Not
  available in the Flatpak, whose sandbox cannot add menu entries.
- **Find What Works** now mentions this when a site works in your browser but
  not in another app.

## 2.4.1 — 2026-12-12

### Fixed

- **With both the deb and the Flatpak installed, each keeps its own login
  entry.** The deb used the same file name that GNOME gives the Flatpak's
  login entry, so turning off **Turn on at login** in the deb could remove
  the Flatpak's entry, and with it the Flatpak's crash recovery at login.
  The deb now uses its own name and never touches the Flatpak's. A login
  entry made by an earlier deb keeps working, and moves to the new name the
  next time you change the switch.
- If both are set to turn on at login, the one that starts second now exits
  quietly instead of showing that HelloShard cannot open.

## 2.4.0 — 2026-12-11

### New

- **A Flatpak, for distributions other than Ubuntu.** Fedora, Debian, Linux
  Mint, Arch and others with GNOME can now install HelloShard from the
  `.flatpak` file on the release page. It changes your real GNOME proxy
  settings, and puts them back after a crash, just like the deb. It does not
  update itself yet: the app tells you when a new version is out.
- The app now describes itself to software centres such as GNOME Software.
- **Copy diagnostics** says whether HelloShard came as a deb, a Flatpak, or
  from source.

## 2.3.0 — 2026-12-11

### New

- **HelloShard speaks German.** It follows your desktop's language. The
  German translation has not yet been checked by a native speaker; please
  report anything that reads oddly.
- **Translations are easy to add.** Each language is one standard `.po` file.
  The [guide](docs/guide.md#translations) shows how.

### Changed

- In languages with longer words, the window opens a little wider, and the
  page names move to the bottom bar a little sooner.
- The activity log and diagnostics stay in English, so bug reports read the
  same for everyone.

## 2.2.1 — 2026-12-11

### Fixed

- **Updates now reach networks that block GitHub Pages.** 2.2.0 got updates
  from `github.io`, which some networks block, so apt could not reach it. The
  repository is now served from GitHub's release downloads, which those
  networks usually allow. If you installed 2.2.0 on such a network, install
  2.2.1 by hand once; updates arrive by themselves after that.

## 2.2.0 — 2026-12-11

### New

- **Updates install themselves.** The package now adds HelloShard's signed apt
  repository, so new versions arrive with your other software updates. To
  stop that, delete `/etc/apt/sources.list.d/helloshard.sources`; upgrades
  will not add it back.
- When a new version is out, the notice says it arrives with your software
  updates, rather than asking you to download it.

## 2.1.2 — 2026-12-11

### Changed

- In Find what works, the row "No splitting" is now **Secure DNS only**, which
  says what it tests: HelloShard's secure DNS, with the site name sent whole.
  With secure DNS off it is called **Without HelloShard**, since it is then
  the same as connecting without HelloShard.

## 2.1.1 — 2026-12-11

### Fixed

- **Find what works said "not blocked here" for sites that are blocked.** It
  only tried the site through HelloShard's secure DNS. When the network's own
  DNS sends a site to a filtered server, the site looked open although the
  browser could not reach it without HelloShard. It now also tries the way a
  browser connects without HelloShard, and says when secure DNS alone gets
  through.

## 2.1.0 — 2026-12-11

### New

- **Find what works.** Enter a blocked site and HelloShard tries every method,
  then offers to switch to the fastest one that gets through. It also says when
  a site is not blocked, when its address is blocked, or when the network
  answers in its place.
- **Three new methods**, chosen in Settings:
  - **Name split** cuts the site's name in two. It is the fastest.
  - **Record split** divides the name between two TLS records, which gets past
    filters that join packets back together.
  - **Record split + pieces** does both.
- **Site Still Blocked?** on Home, and <kbd>Ctrl</kbd>+<kbd>T</kbd>.

### Changed

- "Fragment size" is now "Piece size", and appears only for the methods that
  use it. Existing settings keep the small-pieces method.

## 2.0.0 — 2026-12-11

### Privacy

- **Secure DNS no longer falls back to ordinary DNS by itself.** When every
  secure server failed, HelloShard used to look sites up over ordinary DNS,
  which your network can read and alter. Sites now fail to load instead, with a
  clear message. To get the old behaviour back, turn on **Allow ordinary DNS as
  a backup** in Settings.

### New

- Support Ubuntu 24.04 as well as 26.04.
- Turn on at login, starting the proxy in the background.
- Say when a new version is available. The check can be turned off.
- Copy diagnostics for a bug report, without any sites you visited.
- A welcome screen that explains what HelloShard does and does not do.

### Changed

- Use HelloShard's own version numbers, starting at 2.0.0.
- Test every change automatically on both Ubuntu versions.

## 1.2.1+linux15 — 2026-12-11

### New interface

- Rebuild the app as a native GNOME (GTK 4 and libadwaita) window with Home,
  Activity, and Settings pages. It follows the light or dark theme and adapts
  to narrow windows. GTK replaces Tk as a dependency.
- Replace the app icon with a cracked speech bubble: a "hello" in shards.
- Show uptime and connection counts, and make the activity log searchable.
- Allow settings to be edited while the proxy runs, with a prompt to restart.
- Ask before closing while the proxy is on, and allow running in the background.
- Say so when another app changes the system proxy, or when restoring it fails.

### Fixed

- Restore proxy settings on logout and shutdown. They used to keep pointing at
  a stopped proxy, which left the next login offline. A login task now also
  recovers them after a crash or power loss.
- Stop plain-HTTP requests for one site reaching another when a client reuses
  its proxy connection.
- Stop server-first protocols such as SSH from hanging, and keep data a client
  sends together with its CONNECT request.
- Fragment a ClientHello in full when it arrives in several pieces.
- Try other secure DNS servers when the first is blocked. It used to spend the
  whole time limit on every lookup.
- Resolve local names and `/etc/hosts` entries while secure DNS is on.
- Close open connections on Stop, release connections whose other side has
  gone, and detect dead peers in minutes rather than hours.
- Refuse proxy loops through any loopback address, such as `127.0.0.2`.
- Stop instantly, and clear cached DNS answers on each start.

## 1.2.1+linux14 — 2026-12-10

- Add a clean scalable SVG master for the selected HelloShard mark.
- Use a pre-rendered, antialiased 48 px header icon instead of Tk's coarse pixel
  subsampling; keep the SVG available to the desktop icon theme and README.

## 1.2.1+linux13 — 2026-12-10

- Replace the pixel mark with HelloShard's new refracted-signal and shard icon
  across the app window, launcher, README, and Debian package.
- Keep the icon transparent and legible at desktop launcher sizes.

## 1.2.1+linux12 — 2026-12-10

- Rebrand the Linux application and repository as HelloShard, including its
  Python package, desktop launcher, command, Debian package, and pixel icon.
- Replace the old Debian package on installation while preserving user
  settings and interrupted-session proxy recovery.
- Keep the upstream SNIper attribution and MIT license.

## 1.2.1+linux11 — 2026-12-10

- Replace the launcher icon with a crisp pixel-style mark and show it in the
  app header.
- Make the DNS control state its enabled behavior directly and improve the
  start/stop labels.
- Bound incomplete proxy request headers and reject oversized headers with
  HTTP 431.
- Restrict UDP DNS replies to the selected resolver, use unpredictable query
  IDs, and validate response/question flags.
- Prevent duplicate tooltips and keep them within the visible screen.

## 1.2.1+linux10 — 2026-12-10

- Preserve chunked HTTP request framing when forwarding plain HTTP proxy
  requests, and remove headers nominated by `Connection`.
- Preserve WebSocket upgrade headers through the HTTP proxy.
- Add regression coverage for chunked bodies, connection-nominated headers,
  and protocol upgrades.

## 1.2.1+linux9 — 2026-12-10

- Correctly parse HTTP proxy URLs that have a query but no explicit path.
- Reject malformed HTTP proxy requests and out-of-range destination ports with HTTP 400.
- Add focused regression checks for absolute-form URL parsing.

## 1.2.1+linux8 — 2026-12-10

- Fall back from empty or relative `XDG_STATE_HOME` values to the default
  per-user state directory.
- Sync preference and proxy recovery directory changes for durable updates.

## 1.2.1+linux7 — 2026-12-10

- Remove Windows-only tray, session-watcher, crash-guardian, registry-proxy,
  PAC, and diagnostic code from the Linux source and package.
- Keep Linux proxy lifecycle behavior and add focused Linux server checks.
- Simplify the launcher, UI, and package contents for the GNOME-only target.

## 1.2.1+linux6 — 2026-12-09

- Prevent concurrent Linux app instances from competing over GNOME proxy
  settings.
- Ensure a failed Start closes and joins its listener before returning.
- Update stale platform-specific documentation and align the regression suite
  with the current Linux package and shared server behavior.

## 1.2.1+linux5 — 2026-12-09

- Save Linux app settings automatically in the current user's configuration
  directory and restore them on the next launch.
- Include the custom DNS-over-HTTPS endpoint in saved settings.
- Publish the updated Ubuntu `.deb` package as a GitHub release asset.
- Clarify Linux installation, resolver behavior, limitations, and upstream
  attribution in the documentation.

## Earlier Linux package revisions

Linux package revisions `1.2.1+linux1` through `1.2.1+linux4` delivered the
initial Ubuntu GNOME port and subsequent packaging and documentation fixes.
Their source history is available in the repository commits and their package
assets are listed on the [Releases page](https://github.com/SpiderX09/HelloShard/releases).
