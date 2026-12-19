# Changelog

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
