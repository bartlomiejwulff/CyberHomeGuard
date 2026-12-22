# Changelog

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
