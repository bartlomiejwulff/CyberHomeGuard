# Changelog

## 0.9.21
- "New target" is no longer reported for phones, computers and network devices, even if their behaviour is watched. There, every newly visited site was an alert, and a second one for the FRITZ!Box, which asks on behalf of all devices. Known threats, uploads and all other rules stay as they are, and so does the strict list.
- "New software signature" is no longer reported for phones, computers and servers (NAS), where every app, package or container brings its own. For other devices it now learns for seven days from the first signature on; before, switching on content analysis after the learning phase made almost every signature an alert. A signature could also be reported again every day; fixed.
- Alerts can be turned off where they appear: "Don't report anymore ..." on the card and the incident page, for this device or for all. Turning them on again: System > Alerts and blocks.
- System > Alerts and blocks: every kind of alert has a checkbox to turn it on and off.

## 0.9.20
- Log: no more "Exception occurred during processing of request" when a client closes the connection, as the watchdog of Home Assistant does.
- AdGuard: with some devices asking AdGuard directly and the others through the FRITZ!Box, the detection of DNS forwarding no longer switches back and forth.

## 0.9.19
- App (add-on) for Home Assistant: installation without a command line, web interface in the sidebar, updates by Home Assistant, automatically if you switch that on. See README.
- Moving: a new installation takes over devices, history, alerts, blocks and settings of another one (during the setup or under System > Settings > Moving). The other one then pauses.
- `uninstall.sh` removes CyberHomeGuard, releases its blocks and asks whether settings and recordings should go too.
- Fixed versions: every version is now a [release](https://github.com/bartlomiejwulff/CyberHomeGuard/releases) on GitHub. The update notice looks for the latest release instead of the current state of development, and shows the command for exactly this version.

## 0.9.18
- Incident page: rating and "Mark all as seen" are at the top, proposals for blocking come first, only three alerts are shown at once, and commands and technical details are folded. The title no longer counts alerts of other rules as the same finding ("14× Known threat").
- Overview: open alerts are above the volumes.
- "Don't block" is now also on the card in the list, without opening the incident.
- System has three parts: Settings, Alerts and blocks, Advanced.
- The note about missing e-mail leads to the settings instead of a command line.

## 0.9.17
Blocking
- A blocked domain is now blocked for all devices, in every module that can do it at the same time (AdGuard, DNS filter of the FRITZ!Box, own DNS server). Existing blocks per device are converted when updating; the longest one per domain counts. Blocks also reach a module that is switched on later, and are removed from AdGuard when it is switched off.
- Cutting a whole device off from the internet has its own switch (System > Blocks) and is **off by default**. Without it, such blocks are neither proposed nor made. Device blocks that already exist stay until released.
- Because a domain block now hits everybody, only list-based rules (known threat, tracker) do it automatically. Other rules set to "Block automatically" propose it.
- "Never block" is now "Never block internet": it protects a device from being cut off, not from blocked domains.
- All blocking modes of AdGuard are understood, including a custom IP address and NXDOMAIN. Before, these could lead to a false "Known threat" or "Random domain names".

Fixed
- Saving incomplete settings (e.g. e-mail without a server) stopped the service for good. Such settings are now refused, and a module with incomplete settings no longer keeps the web interface from starting.
- A new critical alert on a device was not mailed as long as an older one of the same rule had not been looked at, up to seven days.
- Alerts waiting to be mailed or sent to a webhook were lost on a restart, a webhook alert also on any error.
- A device that is away could take over traffic of the device that now has its address.
- An accepted contact with a listed address could be overwritten by an unanswered one shortly after.
- Unanswered knocking from the internet no longer violates the strict list.
- Many normal connections to a web service (ports 80, 443) no longer count as password guessing so quickly.
- Rating an incident as harmless also answers its open proposals; a second proposal for the same target no longer fails with "already blocked".
- The address of the list for the FRITZ!Box is the one the box can reach, not that of a VPN or container network.
- "Saved and active" appears only once the service has really restarted.

## 0.9.16
- Fix: on the device page, a long list of outgoing TCP ports under "Normal behaviour" ran out of the card and made the whole page too wide, on phones and on large screens. The list now wraps.

## 0.9.15
- Better recognition of the device category. Many more names are understood (vacuum robots, printers, heating, solar, NAS, consoles, phones by model), also with umlauts and spaces. If the name says nothing, the vendor of the MAC address counts, and after two days the services a device talks to (e.g. the update server of a TV).
- Fixed wrong matches: "Jonas-PC" was a server because of "nas", a Nintendo Switch a network switch, "Worx-Landroid" a phone, and the placeholder names of the FRITZ!Box such as "PC-192-168-178-21" a computer.
- In doubt a device stays "unknown", which is watched. The traffic alone never leads to a category that is watched less, and devices with a private MAC address (phones) are never classified by it.
- The device page shows the vendor and how the category was found. "Automatic" can be chosen again after setting a category by hand; a name given in CyberHomeGuard counts too.
- When updating: categories chosen by hand stay. All others are determined again, so devices that were "unknown" may now fall under the rules of their category, including content analysis if it is on for that category.

## 0.9.14
- New rule "Suspected residential proxy": finds devices that route other people's traffic through your connection, such as cheap TV boxes or apps that "share" bandwidth. It reports in two cases: the device talks to a server of a known proxy network (built-in list, more with `proxies = ["example.com"]` under `[detection]`), or it passes on to one server what it fetches from many unrelated networks, at the same time and in the same amount, in two hours within a day. The second way needs no list and no learning phase, so a device that was hijacked at the factory is found too.
- The rule applies to all devices, comes with an explanation in plain words, and proposes to disconnect the device in action mode. If you run a VPN exit or Tor node yourself, mark the alert as a false alarm.
- Limit: while a device has much traffic of its own (streaming from several servers, browsing), that hides the pattern; it shows in hours when the device is otherwise idle.

## 0.9.13
- Removed: HTTPS to the FRITZ!Box (new in 0.9.11). In practice encrypting the capture cost far too much computing power. Login, TR-064 and capture use HTTP again as before 0.9.11. Nothing to do when updating: if the option was on, the saved setting (also `https = true` in `config.toml`) is ignored, and an address with `https://` is asked over HTTP.

## 0.9.12
- FRITZ!Box DNS filter: the list for the box can now contain the complete HaGeZi Pro (ads, tracking; about 240,000 domains, 5 MB), loaded once a day. Blocks from CyberHomeGuard come on top; duplicates and your exceptions are left out. The box still needs only one address.
- Second option: listed threats that a device contacted go into the list without asking. Marking the alert as a false alarm or rejecting the proposal takes the domain out again; protected devices do not count.
- Both are off by default, work only in action mode and are set under System > Settings > FRITZ!Box DNS filter. The card shows the number of domains and the size, because the internal memory of the box is the limit: during an update it needs about twice the size of the list.

## 0.9.11
- Optional: HTTPS to the FRITZ!Box for login, TR-064 (port 49443) and capture (System > Settings > FRITZ!Box, or `https = true` in `config.toml`). Off by default. The certificate of the box is self-signed, so CyberHomeGuard remembers it at the first contact and stops with a mail and a note when it changes, until the new one is confirmed in the settings. There is no silent fallback to HTTP. Encryption costs the box computing power; `test-fritzbox` shows whether it keeps up.
- Fixed: with an address like `http://192.168.178.1` for the FRITZ!Box, the capture on the LAN interface no longer noticed when it was capturing itself, and the box was not recognised as router.

## 0.9.10
- The fallback interface of the capture can be set in the web interface (System > Settings > FRITZ!Box); empty turns the fallback off, e.g. when the box is reached through a VPN. So far this was only possible with `fallback_interface` in `config.toml`.
- Fix: changing a rule, threshold or category on the system page rebuilt the whole page; the list of rules folded up and the page jumped. The page now stays as it is.

## 0.9.9
- The same finding on several devices (e.g. DNS bypass to dns.google on the TV and the phone) is one card with the devices listed; each name opens the details for that device, "Seen" applies to all. Each device keeps its own incident; critical findings and those waiting for a decision stay on their own.
- Events on a phone: one block per event instead of a table with five columns, so ports and addresses are no longer cut off.
- New version notice: once a day CyberHomeGuard looks on GitHub for the current version number (nothing about the installation is sent). If there is a newer one, the overview and the system page show it with the update command, and one mail per version goes out. Can be turned off in the settings ("Check for new versions").

## 0.9.8
- The mail "Capture not complete" came again each time the share of the traffic seen wobbled around 60 % (reported: about 10 a day). It now comes at most once a week for the same cause, also across restarts, and the share has to reach 75 % before it counts as fine again. The overview still shows the current state.
- A self check that loses packets is repeated after 10 minutes; only if the repeat loses packets too is anyone told. A short peak (much traffic, a busy computer) no longer leads to a mail. The log line of the self check also shows the load of this computer per core.
- Test fix: a test of the daily count of blocked lookups failed when run shortly before midnight.
- If the self check loses packets while this computer is very busy (load per core ≥ 0.9), the note names this computer as the cause instead of the FRITZ!Box. The snaplen tip now names the setting in the interface and is left out if it is already 512 or less.

## 0.9.7
- Fixed: the test for AdGuard behind the FRITZ!Box sometimes failed; the mode was switched before the rules were rewritten. It is now switched only afterwards, and blocks from the interface wait for the switch.
- Not only for 192.168.178.x: the setup assistant suggests the default gateway of this computer as address of the FRITZ!Box (otherwise `fritz.box`), the own DNS module asks the configured FRITZ!Box when no upstream is set, and the router is also recognised when its address is configured as a name.

## 0.9.6
- AdGuard Home as upstream of the FRITZ!Box: AdGuard then only sees the box as client, and blocks per device (`$client=…`) never applied. CyberHomeGuard now recognises this from the query log (80 % of the recent lookups from the router) and sets blocks for all devices instead, so that they apply; existing blocks are rewritten. The module status and block proposals say "for all devices". Lookups that the box makes for the house are no longer counted for the box; the capture sees which device asked.

## 0.9.5
- Fix: a tracker domain blocked by AdGuard still gave "usage measurement" for the device. AdGuard answers blocked HTTPS lookups (type 65, sent by modern TVs next to A/AAAA) with an empty answer, which counted as a normal lookup. A tracker alert now needs a real connection; a lookup alone is no contact.

## 0.9.4
- Fix: a device whose internet use is blocked in the FRITZ!Box was still reported as accepting connections from listed addresses, here over UDP (RustDesk, port 21116). The device answers, but the box drops the answer without a trace; with UDP there is no reset to recognise. CyberHomeGuard now reads from the host list of the box which devices have no internet (`X_AVM-DE_WANAccess`) and does not count accesses to them as accepted, nor their ports as reachable.

## 0.9.3
- Three clear levels: critical, warning, info ("notice" became "info"). Each comes with a coloured label and a plain sentence in the interface and in mails, so that information does not read like an attack.
- One setting "Notify me from" (System > Alerts; default: warning) decides which alerts are mailed and counted. Everything below is still recorded and appears under Alerts > All; open decisions are always shown. The single rules moved into a folded "advanced" section.
- Mail subjects start with the level, e.g. "Critical: Known threat: Samsung-TV".
- Note: with the default, new devices and open port forwardings (both info) are no longer mailed; set "Everything, including info" to keep that.

## 0.9.2
- Below the charts: volumes are estimates from the capture, rather a bit too low, no meter for data usage; with the share of traffic currently captured and where the FRITZ!Box shows exact totals.

## 0.9.1
- System > Modules: the button for a test mail sits with the mail module instead of below all modules.
- Module names are translated (e.g. "Bedrohungslisten" instead of "Threat lists").

## 0.9.0
- New module `fritzfilter`: blocks domains through the DNS filter of the FRITZ!Box (FRITZ!OS 8.50 and newer). CyberHomeGuard offers the list of domains it blocks at its own address (with a secret token); the box fetches it as a filter list. The list only contains what was blocked in action mode, so it stays small. Blocks apply to all devices that use the box as DNS server.
- System > FRITZ!Box DNS filter: checks model and FRITZ!OS of the box (yes / maybe / not yet), shows how to set up the list once and when the box fetched it last.

## 0.8.0
- Setup in the browser: `install.sh` starts CyberHomeGuard and shows an address and a setup code. An assistant guides through password, FRITZ!Box (connection check and capture test) and mail; no SSH or config file needed. `cyberhomeguard setup-code` shows the code again.
- Settings in the web interface (System > Settings): general, FRITZ!Box, mail, AdGuard Home, webhook, threat lists. Stored in the database, they take precedence over config.toml; passwords are never sent to the browser. Saving restarts the service for a moment.
- FRITZ!Box test (`test-fritzbox`) can be started from the web interface; the recommended interface can be taken over with one click.
- Test mail with values that are not saved yet.

## 0.7.1
- Fix: the self check reported packet acceleration although it was off. A fast test download is more than small boxes can copy into the capture, so part of it went missing. The download is now slowed down and goes over IPv4, and "packet acceleration" is only reported if the capture saw the start of the connection and then nothing more. Packets missing all along mean the box cannot keep up (hint on `snaplen`).

## 0.7.0
- The note about an incomplete capture is shorter and says plainly that monitoring continues; VPN and guest network are the usual harmless causes, packet acceleration only when the value drops after a restart of the box.
- Self check of the capture: after the start, after every restart of the box and when traffic is missing, CyberHomeGuard downloads 10 MB itself and counts how much arrives in the capture. Packet acceleration is now detected for sure (mail and note); low coverage from VPN or guest network no longer gives a note. `self_check = false` turns it off.
- Overview: note during the learning phase of the installation with the days left.
- Overview: note when no mail (or webhook) is set up, so alerts would only show up in the interface.
- README: what hardware is enough (Raspberry Pi 4/5, mini PC, existing server; LAN cable recommended) and a step-by-step guide for the Raspberry Pi.

## 0.6.1
- Fix: a device behind a port forwarding whose internet access is blocked in the FRITZ!Box was reported as "accepts connections from listed addresses". The device does answer, but the box stops the answer and resets the connection itself. Such resets are recognised by their TTL (only one hop away, nothing from the internet arrives like that) and no longer count as an accepted connection.

## 0.6.0
- Behaviour analysis. New rules: **scan** (30 addresses on one port or 20 ports on one address within 10 minutes, nobody answers; HTTPS excluded, web ports only for watched devices), **password guessing** (60 accepted connections from the same internet address to the same port within 10 minutes), **upload to a new target** (20 MB a day to a target known for less than a week), **new port** (outgoing TCP port a watched device never used).
- “Many targets” now compares with the device's own usual maximum per hour (three times, at least 40) once there are 48 hours of history; before that the fixed limit applies.
- Device page: new card “Normal behaviour” with usual addresses and upload per hour, the alert thresholds and the ports used.
- Fix: a scan no longer gives one alert per address. “Suspicious service” is grouped per port, and attempts nobody answers do not count as contact with a new target or a fixed IP.
- Addresses that never answered are shown as one line in the device's targets.
- Existing installations learn ports for 7 days before “new port” reports anything.

## 0.5.3
- Fix: lookups of listed domains that AdGuard answered with an empty answer (blocked HTTPS/SVCB lookups, type 65) were reported as contact. A lookup now only counts as contact if it returned a usable address.
- A bare question without a seen answer waits for the answer or AdGuard's log; resolved lookups are reported right away.
- Look back only reports targets with a connection, not lookups alone.

## 0.5.2
- Fix: downloads of the machine CyberHomeGuard runs on were mistaken for the capture capturing itself. The capture then switched to 3-0 for good and stopped until a restart. Now only the capture stream from the box counts, and the switch is temporary.

## 0.5.1
- New setting `fallback_interface` under `[module.fritzbox]`; `""` turns the fallback off (for boxes where 3-0 does not work).
- The status now shows why the own interface failed, not why the fallback failed.

## 0.5.0
- Renamed from Heimwaechter to **CyberHomeGuard**; first public release under GPL-3.0.
- Code, configuration, database and API in English. `install.sh` takes over an existing Heimwaechter installation.
- Web interface, alerts, guidance and mails in English, German and Polish.

## 0.4.1 (Heimwaechter)
- Lookups already blocked by AdGuard or the own DNS no longer raise alerts; they are counted instead.
- Fewer repeated alerts: one alert per port for access from outside, same rule joins the open incident.
- Long timelines scroll inside their card.

## 0.4.0 (Heimwaechter)
- Incidents with detail page: assessment, events, remote addresses with network operator, timeline, pcap evidence.
