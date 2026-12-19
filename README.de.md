# CyberHomeGuard

Deutsch · **[English](README.md)**

Zeigt, welches Gerät im Heimnetz wann wohin wie viel funkt, meldet Auffälliges per Mail und sperrt auf Wunsch.
Gemacht fürs Heimnetz hinter einer FRITZ!Box: läuft *neben* dem Router, nicht dazwischen. Fällt CyberHomeGuard aus,
läuft das Internet weiter.

Reines Python ohne Zusatzpakete, keine Cloud, keine Telemetrie. Nach außen geht nur der tägliche Abruf der
Bedrohungslisten. Oberfläche auf Deutsch, Englisch und Polnisch.

<p align="center">
  <img src="docs/overview.png" width="270" alt="Übersicht">
  <img src="docs/incident.png" width="270" alt="Vorfallseite">
</p>

## Die zwei Modi

| | Monitor (Standard) | Action |
|---|---|---|
| Aufzeichnen, Statistik, Alarme | ja | ja |
| Sperren vorschlagen oder von Hand setzen | nein | ja |
| Automatisch sperren | nein | nur bei Regeln, die du darauf stellst |

Zurück auf Monitor hebt alle Sperren auf. Beim Wechsel auf Action werden vorhandene Alarme nur zu Vorschlägen.
Geräte mit „Nie sperren“ bleiben unangetastet. Mehr als fünf automatische Sperren pro Stunde gibt es nicht.

## Installation (LXC oder VM mit Debian 12/13)

1 bis 2 Kerne, 512 MB RAM, 8 GB Platte, feste IP im Heimnetz, Python 3.11 oder neuer.

1. In der FRITZ!Box unter System > FRITZ!Box-Benutzer einen eigenen Benutzer mit dem Recht „FRITZ!Box Einstellungen“
   anlegen, ohne Zugang aus dem Internet. Unter Heimnetz > Netzwerk > Netzwerkeinstellungen den „Zugriff für
   Anwendungen“ erlauben.
2. Herunterladen und installieren:

       git clone https://github.com/bartlomiejwulff/cyberhomeguard.git
       cd cyberhomeguard && sudo ./install.sh

3. Den angezeigten vier Schritten folgen. Später genügt `cyberhomeguard config`: bearbeiten, prüfen, neu starten.
   `cyberhomeguard test-fritzbox` nennt am Ende die passende Schnittstelle. Für Mails auf Deutsch
   `language = "de"` unter `[general]` setzen; die Sprache der Oberfläche wählst du dort selbst.

Zum Aktualisieren `install.sh` der neuen Version ausführen. Erst ansehen: `cyberhomeguard demo --port 8091`
(Passwort: demo).

**Von Heimwächter?** `install.sh` findet die alte Installation und übernimmt Konfiguration, Datenbank, Passwort und
Belege. Die alte Installation wird angehalten, bleibt aber erhalten. Befehle heißen jetzt englisch:
`password`, `check`, `stop-captures`; die Konfiguration hat englische Schlüssel (wird automatisch umgesetzt).

Alles Weitere (Paketbeschleunigung, Prüfungen, Vorfälle, Module, Grenzen) steht ausführlich im
[englischen README](README.md).

## Datenschutz

Gespeichert werden Gerät, Ziel, Menge, Zeit, Befunde und als Beleg Paketköpfe, keine Nutzdaten. Trotzdem lässt sich
daraus der Alltag aller im Haushalt ablesen. Mitbewohner sollten davon wissen und zustimmen, Gäste gehören ins
Gastnetz. Die Oberfläche gehört nicht ins Internet; von außen nur per VPN.

## Lizenz

Copyright © 2026 Bartlomiej Wulff. Lizenziert unter der [GNU General Public License v3.0](LICENSE).
Unabhängiges Projekt, nicht verbunden mit AVM. FRITZ!Box ist eine Marke der AVM GmbH.
