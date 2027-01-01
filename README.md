# CyberHomeGuard

**[Deutsch](README.de.md)** · English · **[Polski](README.pl.md)**

Shows which device in your home network talks to where, when and how much, reports anything suspicious by mail and
blocks on request. Made for the home network behind a FRITZ!Box: it runs *next to* the router, not in between. If
CyberHomeGuard fails, the internet keeps working.

Plain Python without extra packages, no cloud, no telemetry. The only outbound traffic is the daily download of the
threat lists, a short test download for the self check (see below) and a daily look on GitHub whether there is a new
version (can be turned off in the settings). Web interface in English, German and Polish.

<p align="center">
  <img src="docs/overview.png" width="270" alt="Overview">
  <img src="docs/incident.png" width="270" alt="Incident page">
  <img src="docs/scan.png" width="270" alt="Scan alert">
</p>

*Screenshots of the demo with made-up data (`cyberhomeguard demo`).*

## Two modes

| | Monitor (default) | Action |
|---|---|---|
| Recording, statistics, alerts | yes | yes |
| Propose blocks or block by hand | no | yes |
| Block automatically | no | only for rules you set to it |

Switching back to Monitor releases all blocks. Switching to Action only turns existing alerts into proposals.

- **Domains** are blocked for all devices, through everything that is set up: AdGuard Home, the DNS filter of the
  FRITZ!Box, the own DNS server. Only list-based rules (known threats, trackers) can do that automatically; others propose it.
- **Whole devices** are cut off from the internet through the FRITZ!Box. That has its own switch under System and is off
  by default. Devices marked “Never block internet” are left alone.

There are never more than five automatic blocks per hour.

## Installation

### What you need

A small computer that runs all the time. Best connect it to the FRITZ!Box with a LAN cable: the box sends all
internet traffic of the house a second time to this computer. Wi-Fi works too, but with fast connections packets are
more likely to go missing, and the Wi-Fi gets busier.

| Computer | Note |
|---|---|
| Raspberry Pi 4 or 5, 2 GB RAM are enough | cheap, quiet, low power; with Raspberry Pi OS Lite (64-bit) |
| Raspberry Pi 3 B+ | works, rather for slower connections |
| mini PC or old laptop | with Debian 12 or 13 |
| existing server, e.g. with Proxmox | as LXC container or VM with Debian 12 or 13 |

At least 1 core, 512 MB RAM, 8 GB storage and Python 3.11 or newer (included in Raspberry Pi OS and Debian 12/13). The
database writes all the time: on a Raspberry Pi, better use a good memory card (A2) or a USB SSD.

### With Home Assistant

If you have Home Assistant OS (Raspberry Pi 4/5, Home Assistant Green, mini PC, VM), you need no other computer and no
command line. FRITZ!Box and Home Assistant must be in the same network.

[![Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fbartlomiejwulff%2FCyberHomeGuard)

1. Click the button, or add `https://github.com/bartlomiejwulff/CyberHomeGuard` as a repository in the app store
   (formerly add-ons) of Home Assistant.
2. Install and start CyberHomeGuard. The setup code is under “Log”.
3. Switch on “Auto update”: Home Assistant then installs new versions by itself.

More in the [documentation of the app](homeassistant/cyberhomeguard/DOCS.md). The rest of this chapter is for all other computers.

### Preparing a Raspberry Pi

If you already have a Linux computer, skip to the next section.

1. Write “Raspberry Pi OS Lite (64-bit)” to the memory card with the
   [Raspberry Pi Imager](https://www.raspberrypi.com/software/). In the Imager's settings, set a user name and password
   and turn on SSH.
2. Connect the Pi to the FRITZ!Box, best with a LAN cable, and switch it on (for Wi-Fi, enter it in the Imager). In the FRITZ!Box under Home Network > Network,
   edit the Pi (pencil) and tick “Always assign this network device the same IPv4 address”.
3. Log in from your own PC (Windows: PowerShell, Mac: Terminal): `ssh username@IP-of-the-Pi`.
   Then `sudo apt install -y git` and continue below.

### Installing CyberHomeGuard

1. Download and install:

       git clone https://github.com/bartlomiejwulff/cyberhomeguard.git
       cd cyberhomeguard && sudo ./install.sh

2. At the end, `install.sh` shows an address and a setup code. Open the address in your browser and enter the code.
3. An assistant guides you through the rest: a password for the interface, the FRITZ!Box (with a check of the
   connection and a test of the capture, about 3 minutes) and mail. It also explains how to create the FRITZ!Box user.

Everything can be changed later under System > Settings; saving restarts CyberHomeGuard for a moment. If you prefer
files: `cyberhomeguard config` edits `/etc/cyberhomeguard/config.toml`, checks it and restarts. What was set in the web
interface takes precedence over the file. On the command line, `cyberhomeguard test-fritzbox` runs the same test as
the assistant (stop the service first); it transfers about 175 MB to and from speed.cloudflare.com.

The interface and a mail tell you when there is a new [version](https://github.com/bartlomiejwulff/CyberHomeGuard/releases)
and show the command for it, e.g. `git fetch --tags && git checkout -q v0.9.21 && sudo ./install.sh` in the CyberHomeGuard folder. To look first: `cyberhomeguard demo --port 8091` shows the interface
with made-up data (password: demo). Without installing: `python3 -m cyberhomeguard demo`.

**Moving or removing.** A new installation takes over everything from another one: System > Settings > Moving, or during the
setup. `sudo ./uninstall.sh` removes CyberHomeGuard and asks whether settings and recordings should go too.

**Coming from Heimwaechter?** `install.sh` finds the old installation and takes over configuration, database,
password and evidence files. The old installation is stopped but left in place, so you can go back.

### Packet acceleration

Many FRITZ!Boxes route running connections past the capture via packet acceleration. CyberHomeGuard then still
sees who contacts whom, but hardly any volumes. Fix: Help and Info > FRITZ!Box Support > packet acceleration
inactive. This costs CPU power of the box and only lasts until its next restart. CyberHomeGuard checks this itself: after its
start, after every restart of the box and when traffic is missing, it downloads 10 MB from speed.cloudflare.com and
counts how much of it shows up in the capture. If most of it is missing, packet acceleration is on, and you get a mail
and a note in the interface. If the download arrived completely, the missing rest is harmless (VPN, guest network)
and there is no note. `self_check = false` under `[module.fritzbox]` turns the check off.

### Speed and busy interfaces

A running capture can slow the FRITZ!Box down, because it has to copy every packet. `test-fritzbox` measures the
speed with and without capture. Often helpful: `snaplen = 512` under `[module.fritzbox]`; some browsers' target
names are then missing.

The box allows only one capture per interface. Before test and diagnosis: `systemctl stop cyberhomeguard`. If the
interface is busy, the service ends the old capture itself, if necessary all on the box (at most every 15 minutes),
and meanwhile falls back to `3-0` (System > Settings > FRITZ!Box, "Fallback interface"; empty turns that off, e.g. if 3-0
does not work on your box). By hand: `cyberhomeguard stop-captures`. If the capture breaks off for another reason,
`cyberhomeguard diagnose` (about four minutes) tries the variants one by one. The output contains only numbers.

## What is checked

**Known threats**, for all devices and without a learning phase: domains and IPs are compared with these lists. They
are downloaded once a day, the comparison runs locally, nobody learns about your browsing.

| List | Content |
|---|---|
| HaGeZi Threat Intelligence Feeds ([github.com/hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists), GPL-3.0) | about 800,000 domains, 37,000 IPs |
| Spamhaus DROP (© The Spamhaus Project, [spamhaus.org/drop](https://www.spamhaus.org/drop/)) | networks used by criminals |
| ThreatFox by abuse.ch, optional with your own key | C2 servers with port and malware name |

Lookups that a filter already blocked (AdGuard, the own DNS, or any answer that leads nowhere: 0.0.0.0, ::, NXDOMAIN,
REFUSED or an empty answer) do not raise an alert, because no contact happened. They are counted under Alerts > Blocked threats. An alert
only comes when a watched device (TV, IoT, camera) keeps trying, or when “Also report blocked threats” is on. A real
connection to a listed domain is always reported, even if the lookup was blocked. New lists are also compared with the
stored targets of the last weeks.

**Behaviour analysis**: during the learning phase (14 days) every device learns its normal behaviour: targets, ports,
addresses per hour and upload per hour. The device page shows it under “Normal behaviour”, with the thresholds. After
that, these stand out:

| What | When |
|---|---|
| Scan | 30 addresses on the same port, or 20 ports on one address, within 10 minutes, and nobody answers (HTTPS excluded) |
| Password guessing | 60 accepted connections from the same internet address to the same port within 10 minutes |
| Suspected residential proxy | contact with a server of a known proxy network, or in two hours within a day the device passes on to one server what it fetches from at least 20 other networks at the same time |
| Many targets | three times the device's own usual maximum per hour, at least 40 (before 48 hours of history: the fixed limit) |
| Upload | more per hour than the upload limit and three times the maximum of the last two weeks |
| Upload to a new target | 20 MB in a day to a target the device only knows for less than a week |
| New port | an outgoing TCP port the device never used (not 53, 80, 443, 853) |
| Fixed rhythm, random names, DNS tunnel | contact like a clock, many failed lookups, hidden data in DNS names |
| Also | Telnet or mail sending, new targets, DNS bypass, fixed IPs without DNS |

Scans, suspected residential proxies, password guessing, random names and DNS tunnels count for every device. The rest applies to the device
categories chosen under System. New targets are never reported for phones, computers and network devices: there, every newly
visited site would be an alert.

**Content**, only for TVs, smart home and cameras (selectable, never for “unknown”; phones and computers need the
consent of the people using them):

- passwords, device IDs, MAC address, location or Wi-Fi name sent unencrypted
- wrong protocol on standard ports, e.g. no TLS on 443
- malware patterns in clear text: crypto mining, worm commands, SOCKS proxy, IRC, Android remote debugging
- software signature (JA4) of TLS connections, TLS version, for TLS 1.2 also the server certificate
- software identifier and requested paths for HTTP, identifiers in them are replaced by *

Analysis happens in memory; only the finding is stored, never passwords, parameters or payload. Encrypted content stays
locked. A verdict is only given if the start of a connection was captured without gaps (`snaplen = 1600`).

Not detected: brand-new C2 servers, malicious code behind large cloud services, attacks between devices in the home network.

## Levels

Every alert has one of three levels, each with a plain sentence in the interface and in mails:

| Level | Meaning |
|---|---|
| Critical | Probably a real problem. Please act now. (known threat, suspected residential proxy, malware pattern) |
| Warning | Unusual, but often harmless. Worth a look. (scan, password guessing, unusual upload) |
| Info | No reason to worry, just for your information. (new device, new target, tracker) |

System > Alerts and blocks > “Notify me from” decides from which level on you get mails and the counter counts (default: warning). Everything below is still recorded and appears under Alerts > All.

Every kind of alert can be turned off: with “Don't report anymore …” right on the alert, for one device or for all, or under System > Alerts and blocks. That is also where you turn it on again. Critical alerts can only be turned off under System.

## Incidents

Whatever stands out on a device in quick succession becomes an **incident**; the same rule on the same device joins the
open incident. Only the first alert is mailed, later only a more severe one. The incident page (link in the mail) shows:

- **Assessment** per rule: what it means, when it is usually harmless, what to do now, commands to copy
- **Alerts** with every event: direction (sure or assumed), ports, protocol, volume, whether it was accepted
- **Remote addresses**: reverse DNS name, network operator (ASN) and country, list, other devices with the same
  remote address, links to AbuseIPDB, Shodan, VirusTotal, URLhaus, ThreatFox (opened by you only)
- **Timeline**: all traffic of the device ten minutes before and after, hits marked
- **Evidence**: for hits on threat lists, the packet headers of the connection as pcap for Wireshark, without content
- **Rating** (open, harmless, confirmed) and a note

Network operator and country come from the [iptoasn.com](https://iptoasn.com) database, downloaded daily with the
lists (about 7 MB, `asn = false` turns it off).

## Modules

| Module | Task | Needed? |
|---|---|---|
| fritzbox | capture, device list, block whole devices | one data source is required |
| interface | capture on the mirror port of a switch | alternative |
| dns | own DNS server: see lookups, block domains, block lists | optional |
| adguard | the same via an existing AdGuard Home | optional |
| threats | load threat lists, active without an entry | optional |
| mail | alerts and reports | optional |
| webhook | alerts as JSON, e.g. for Home Assistant | optional |
| fritzfilter | block domains via the DNS filter of the FRITZ!Box (FRITZ!OS 8.50+), for all devices | optional |

Blocking single domains needs `dns`, `adguard` or `fritzfilter`. If AdGuard Home is the upstream of the FRITZ!Box (devices ask the box), AdGuard only sees the box; CyberHomeGuard recognises that and learns from the capture which device asked. It does not matter which blocking mode is set in AdGuard. With `fritzfilter`, CyberHomeGuard offers a small list of the domains it blocks at its own address; the FRITZ!Box fetches it as one of its DNS filter lists. System > FRITZ!Box DNS filter checks whether your box has the filter and shows how to set it up once. Optionally it also contains the complete list HaGeZi Pro (ads, tracking; `hagezi_pro`) and detected threats (`add_detected`), both only in Action mode. The limit is the internal memory of the box: during an update it briefly needs about twice the size of the list. Own modules: derive from `cyberhomeguard.module.Module` and add
them with `[module.name]` and `class = "package.file:Class"`.

## What it cannot do

- Read encrypted content. Visible there are target, volume, time and the software signature.
- Name targets that hide their name (Encrypted Client Hello).
- Block single IP addresses. That would need CyberHomeGuard as the gateway.
- Judge traffic between devices in the home network.
- Reliably recognise devices that change their MAC address.

The capture uses a diagnostic function of the FRITZ!Box without an official interface. An update can change it.

## Privacy

Stored are device, target, volume, time, the findings above and packet headers as evidence, no payload. Still, the
daily life of everyone in the household can be read from it. People living with you should know and agree; guests
belong in the guest network. The web interface speaks HTTP and does not belong on the internet; from outside only via VPN.
Monitoring other people's devices may be restricted by law where you live.

## Development

    python3 -m unittest          # tests, no network needed
    python3 -m cyberhomeguard demo

Translations are in `cyberhomeguard/i18n/{en,de,pl}.json`; all three must have the same keys and placeholders (the tests
check this). Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

Copyright © 2026 Bartlomiej Wulff. Licensed under the [GNU General Public License v3.0](LICENSE).

CyberHomeGuard is an independent project and not affiliated with AVM. FRITZ!Box is a trademark of AVM GmbH. The threat
lists are provided by their maintainers under their own terms and are downloaded at runtime, not shipped with this project.
