# CyberHomeGuard

Deutsch · **[English](README.md)** · **[Polski](README.pl.md)**

Zeigt, welches Gerät im Heimnetz wann wohin wie viel funkt, meldet Auffälliges per Mail und sperrt auf Wunsch.
Gemacht fürs Heimnetz hinter einer FRITZ!Box: läuft *neben* dem Router, nicht dazwischen. Fällt CyberHomeGuard aus,
läuft das Internet weiter.

Reines Python ohne Zusatzpakete, keine Cloud, keine Telemetrie. Nach außen gehen nur der tägliche Abruf der
Bedrohungslisten, ein kurzer Test-Download für die Selbstprüfung (siehe unten) und ein täglicher Blick auf GitHub, ob es
eine neue Version gibt (in den Einstellungen abschaltbar). Oberfläche auf Deutsch, Englisch und Polnisch.

<p align="center">
  <img src="docs/overview.png" width="270" alt="Übersicht">
  <img src="docs/incident.png" width="270" alt="Vorfallseite">
  <img src="docs/scan.png" width="270" alt="Scan-Alarm">
</p>

*Screenshots der Demo mit erfundenen Daten (`cyberhomeguard demo`).*

## Die zwei Modi

| | Monitor (Standard) | Action |
|---|---|---|
| Aufzeichnen, Statistik, Alarme | ja | ja |
| Sperren vorschlagen oder von Hand setzen | nein | ja |
| Automatisch sperren | nein | nur bei Regeln, die du darauf stellst |

Zurück auf Monitor hebt alle Sperren auf. Beim Wechsel auf Action werden vorhandene Alarme nur zu Vorschlägen.

- **Domains** werden für alle Geräte gesperrt, und zwar überall, wo es eingerichtet ist: AdGuard Home, DNS-Filter der
  FRITZ!Box, eigener DNS-Server. Automatisch geht das nur bei Regeln mit Listen (bekannte Bedrohungen, Tracker), andere
  schlagen es vor.
- **Ganze Geräte** trennt die FRITZ!Box vom Internet. Dafür gibt es unter System einen eigenen Schalter, der ab Werk aus
  ist. Geräte mit „Internet nicht sperren“ bleiben unangetastet.

Mehr als fünf automatische Sperren pro Stunde gibt es nicht.

## Installation

### Was du brauchst

Einen kleinen Rechner, der dauerhaft läuft. Am besten hängt er per LAN-Kabel an der FRITZ!Box: Die Box schickt den
gesamten Internetverkehr des Hauses ein zweites Mal an diesen Rechner. WLAN geht auch, bei schnellen Anschlüssen fehlen
dann aber eher Pakete, und das WLAN ist stärker ausgelastet.

| Rechner | Hinweis |
|---|---|
| Raspberry Pi 4 oder 5, 2 GB RAM reichen | günstig, leise, braucht wenig Strom; mit Raspberry Pi OS Lite (64-bit) |
| Raspberry Pi 3 B+ | geht, eher für langsamere Anschlüsse |
| Mini-PC oder alter Laptop | mit Debian 12 oder 13 |
| vorhandener Server, z. B. mit Proxmox | als LXC-Container oder VM mit Debian 12 oder 13 |

Mindestens 1 Kern, 512 MB RAM, 8 GB Speicher und Python 3.11 oder neuer (bei Raspberry Pi OS und Debian 12/13 schon
dabei). Die Datenbank schreibt laufend: Beim Raspberry Pi lieber eine gute Speicherkarte (A2) oder eine USB-SSD nehmen.

### Mit Home Assistant

Mit Home Assistant OS (Raspberry Pi 4/5, Home Assistant Green, Mini-PC, VM) brauchst du keinen weiteren Rechner und
keine Kommandozeile. FRITZ!Box und Home Assistant müssen im selben Netz sein.

[![Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fbartlomiejwulff%2FCyberHomeGuard)

1. Auf den Knopf klicken oder im App-Store (früher Add-ons) von Home Assistant
   `https://github.com/bartlomiejwulff/CyberHomeGuard` als Repository hinzufügen.
2. CyberHomeGuard installieren und starten. Der Einrichtungscode steht unter „Protokoll“.
3. „Automatische Updates“ einschalten: Dann installiert Home Assistant neue Versionen selbst.

Mehr in der [Anleitung der App](homeassistant/cyberhomeguard/DOCS.md#deutsch). Der Rest dieses Kapitels gilt für alle anderen Rechner.

### Raspberry Pi vorbereiten

Wer schon einen Linux-Rechner hat, springt zum nächsten Abschnitt.

1. Mit dem [Raspberry Pi Imager](https://www.raspberrypi.com/software/) „Raspberry Pi OS Lite (64-bit)“ auf die
   Speicherkarte schreiben. In den Einstellungen des Imagers Benutzername und Passwort festlegen und SSH einschalten.
2. Den Pi am besten per LAN-Kabel an die FRITZ!Box anschließen und einschalten (für WLAN im Imager das WLAN eintragen). In der FRITZ!Box unter Heimnetz > Netzwerk beim
   Pi auf den Stift tippen und „Diesem Netzwerkgerät immer die gleiche IPv4-Adresse zuweisen“ anhaken.
3. Vom eigenen PC aus anmelden (Windows: PowerShell, Mac: Terminal): `ssh benutzername@IP-des-Pi`.
   Dann `sudo apt install -y git` und weiter wie unten.

### CyberHomeGuard installieren

1. Herunterladen und installieren:

       git clone https://github.com/bartlomiejwulff/cyberhomeguard.git
       cd cyberhomeguard && sudo ./install.sh

2. Am Ende zeigt `install.sh` eine Adresse und einen Einrichtungscode. Die Adresse im Browser öffnen und den Code
   eingeben.
3. Ein Assistent führt durch den Rest: Passwort für die Oberfläche, FRITZ!Box (mit Verbindungsprüfung und einem Test
   des Mitschnitts, etwa 3 Minuten) und Mail. Wie man den FRITZ!Box-Benutzer anlegt, erklärt er auch.

Alles lässt sich später unter System > Einstellungen ändern; Speichern startet CyberHomeGuard kurz neu. Wer lieber
mit Dateien arbeitet: `cyberhomeguard config` bearbeitet `/etc/cyberhomeguard/config.toml`, prüft sie und startet neu.
Was in der Oberfläche eingestellt wurde, gilt vor der Datei. Auf der Kommandozeile macht `cyberhomeguard test-fritzbox`
denselben Test wie der Assistent (vorher den Dienst stoppen); er überträgt etwa 175 MB von und zu speed.cloudflare.com.

Gibt es eine neue [Version](https://github.com/bartlomiejwulff/CyberHomeGuard/releases), sagen es die Oberfläche und eine
Mail und zeigen den Befehl dafür, z. B. `git fetch --tags && git checkout -q v0.9.21 && sudo ./install.sh` im CyberHomeGuard-Ordner. Erst ansehen: `cyberhomeguard demo --port 8091` zeigt die
Oberfläche mit erfundenen Daten (Passwort: demo). Ohne Installation: `python3 -m cyberhomeguard demo`.

**Umziehen oder entfernen.** Eine neue Installation übernimmt alles von einer anderen: System > Einstellungen > Umzug oder
bei der Einrichtung. `sudo ./uninstall.sh` entfernt CyberHomeGuard und fragt, ob auch Einstellungen und Aufzeichnungen weg sollen.

**Von Heimwächter?** `install.sh` findet die alte Installation und übernimmt Konfiguration, Datenbank, Passwort und
Belege. Die alte Installation wird angehalten, bleibt aber erhalten, du kannst also zurück. Befehle heißen jetzt
englisch (`password`, `check`, `stop-captures`), die Konfiguration hat englische Schlüssel und wird automatisch
umgesetzt.

### Paketbeschleunigung

Viele FRITZ!Boxen leiten laufende Verbindungen per Paketbeschleunigung am Mitschnitt vorbei. CyberHomeGuard sieht dann
zwar, wer mit wem spricht, aber kaum Mengen. Abhilfe: Hilfe und Info > FRITZ!Box-Support > Paketbeschleunigung
deaktivieren. Das kostet Rechenleistung der Box und hält nur bis zu ihrem nächsten Neustart. CyberHomeGuard prüft das selbst: nach
dem Start, nach jedem Neustart der Box und wenn Verkehr fehlt, lädt es 10 MB von speed.cloudflare.com und zählt, wie
viel davon im Mitschnitt ankommt. Fehlt das meiste, ist die Paketbeschleunigung an, und du bekommst eine Mail und einen
Hinweis in der Oberfläche. Kam der Download vollständig an, ist der fehlende Rest harmlos (VPN, Gastnetz), und es gibt
keinen Hinweis. `self_check = false` unter `[module.fritzbox]` schaltet die Prüfung ab.

### Geschwindigkeit und belegte Schnittstellen

Ein laufender Mitschnitt kann die FRITZ!Box bremsen, weil sie jedes Paket kopieren muss. `test-fritzbox` misst die
Geschwindigkeit mit und ohne Mitschnitt. Oft hilfreich: `snaplen = 512` unter `[module.fritzbox]`; dann fehlen bei
manchen Browsern die Zielnamen.

Die Box erlaubt pro Schnittstelle nur einen Mitschnitt. Vor Test und Diagnose: `systemctl stop cyberhomeguard`. Ist die
Schnittstelle belegt, beendet der Dienst den alten Mitschnitt selbst, notfalls alle auf der Box (höchstens alle
15 Minuten), und weicht solange auf `3-0` aus (System > Einstellungen > FRITZ!Box, „Ersatz-Schnittstelle“; leer schaltet
das ab, z. B. wenn 3-0 auf deiner Box nicht funktioniert). Von Hand: `cyberhomeguard stop-captures`. Bricht der Mitschnitt
aus einem anderen Grund ab, probiert `cyberhomeguard diagnose` (etwa vier Minuten) die Varianten nacheinander durch. Die Ausgabe enthält nur Zahlen.

## Was geprüft wird

**Bekannte Bedrohungen**, für alle Geräte und ohne Lernphase: Domains und IPs werden mit diesen Listen verglichen. Sie
werden einmal täglich geladen, der Abgleich läuft lokal, niemand erfährt, was ihr ansurft.

| Liste | Inhalt |
|---|---|
| HaGeZi Threat Intelligence Feeds ([github.com/hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists), GPL-3.0) | etwa 800.000 Domains, 37.000 IPs |
| Spamhaus DROP (© The Spamhaus Project, [spamhaus.org/drop](https://www.spamhaus.org/drop/)) | Netze in der Hand von Kriminellen |
| ThreatFox von abuse.ch, optional mit eigenem Schlüssel | C2-Server mit Port und Name der Schadsoftware |

Abfragen, die ein Filter schon gesperrt hat (AdGuard, der eigene DNS oder jede Antwort, die ins Leere führt: 0.0.0.0,
::, NXDOMAIN, REFUSED oder eine leere Antwort), lösen keinen Alarm aus, denn es kam kein Kontakt zustande. Sie werden
unter Alarme > Gesperrte Bedrohungen gezählt. Ein Alarm kommt nur, wenn ein überwachtes Gerät (Fernseher, IoT, Kamera)
es immer wieder versucht oder „Auch gesperrte Bedrohungen melden“ eingeschaltet ist. Eine echte Verbindung zu einer
gelisteten Domain wird immer gemeldet, auch wenn die Abfrage gesperrt war. Neue Listen werden auch mit den
gespeicherten Zielen der letzten Wochen abgeglichen.

**Verhaltensanalyse**: In der Lernphase (14 Tage) lernt jedes Gerät sein Normalverhalten: Ziele, Ports, Adressen pro
Stunde und Upload pro Stunde. Die Geräteseite zeigt es unter „Normalverhalten“, zusammen mit den Schwellen. Danach
fällt auf:

| Was | Wann |
|---|---|
| Scan | 30 Adressen auf demselben Port oder 20 Ports auf einer Adresse in 10 Minuten, und niemand antwortet (HTTPS ausgenommen) |
| Passwortraten von außen | 60 angenommene Verbindungen derselben Internetadresse auf denselben Port in 10 Minuten |
| Verdacht auf Residential Proxy | Kontakt zu einem Server eines bekannten Proxy-Netzes, oder das Gerät gibt in zwei Stunden eines Tages an einen Server weiter, was es gleichzeitig aus mindestens 20 anderen Netzen holt |
| Ungewöhnlich viele Ziele | das Dreifache des eigenen üblichen Maximums pro Stunde, mindestens 40 (vor 48 Stunden Verlauf: die feste Grenze) |
| Ungewöhnlicher Upload | pro Stunde mehr als die Upload-Grenze und das Dreifache des Maximums der letzten zwei Wochen |
| Upload an neues Ziel | 20 MB an einem Tag an ein Ziel, das das Gerät erst seit weniger als einer Woche kennt |
| Neuer Port | ein ausgehender TCP-Port, den das Gerät nie genutzt hat (nicht 53, 80, 443, 853) |
| Fester Rhythmus, Zufallsnamen, DNS-Tunnel | Kontakt wie ein Uhrwerk, viele fehlgeschlagene Abfragen, versteckte Daten in DNS-Namen |
| Außerdem | Telnet oder Mailversand, neue Ziele, DNS-Umgehung, feste IPs ohne DNS |

Scans, Verdacht auf Residential Proxy, Passwortraten, Zufallsnamen und DNS-Tunnel gelten für jedes Gerät. Der Rest gilt für die Gerätearten, die
unter System ausgewählt sind. Neue Ziele werden bei Handys, Computern und Netzwerkgeräten nie gemeldet: Dort wäre jede neu
besuchte Seite ein Alarm.

**Inhalte**, nur für Fernseher, Smart Home und Kameras (auswählbar, nie für „unbekannt“; Handys und Computer brauchen die
Zustimmung der Menschen, die sie nutzen):

- unverschlüsselt gesendete Passwörter, Geräte-IDs, MAC-Adresse, Standort oder WLAN-Name
- falsches Protokoll auf Standardports, z. B. kein TLS auf 443
- Schadmuster im Klartext: Krypto-Mining, Wurmbefehle, SOCKS-Proxy, IRC, Android-Fernwartung (ADB)
- Software-Signatur (JA4) von TLS-Verbindungen, TLS-Version, bei TLS 1.2 auch das Serverzertifikat
- Software-Kennung und abgerufene Pfade bei HTTP, Kennungen darin werden durch * ersetzt

Die Auswertung läuft im Arbeitsspeicher; gespeichert wird nur der Befund, nie Passwörter, Parameter oder Nutzdaten.
Verschlüsseltes bleibt verschlossen. Ein Urteil gibt es nur, wenn der Anfang einer Verbindung lückenlos mitgeschnitten
wurde (`snaplen = 1600`).

Nicht erkannt werden: brandneue C2-Server, Schadcode hinter großen Cloud-Diensten, Angriffe zwischen Geräten im Heimnetz.

## Stufen

Jeder Alarm hat eine von drei Stufen, jeweils mit einem Satz in Alltagssprache in der Oberfläche und in Mails:

| Stufe | Bedeutung |
|---|---|
| Kritisch | Wahrscheinlich ein echtes Problem. Bitte jetzt handeln. (bekannte Bedrohung, Verdacht auf Residential Proxy, Schadmuster) |
| Warnung | Ungewöhnlich, aber oft harmlos. Ein Blick lohnt sich. (Scan, Passwortraten, ungewöhnlicher Upload) |
| Info | Kein Grund zur Sorge, nur zur Information. (neues Gerät, neues Ziel, Tracker) |

Unter System > Alarme und Sperren > „Benachrichtigen ab“ stellst du ein, ab welcher Stufe Mails kommen und der Zähler zählt (Standard: Warnung). Alles darunter wird trotzdem aufgezeichnet und steht unter Alarme > Alle.

Jede Alarmart lässt sich abschalten: mit „Nicht mehr melden …“ direkt am Alarm, für ein Gerät oder für alle, oder unter System > Alarme und Sperren. Dort schaltest du sie auch wieder ein. Kritische Alarme lassen sich nur unter System abschalten.

## Vorfälle

Was an einem Gerät kurz hintereinander auffällt, wird zu einem **Vorfall**; dieselbe Regel am selben Gerät kommt zum
offenen Vorfall dazu. Gemailt wird nur der erste Alarm, danach nur ein schwererer. Die Vorfallseite (Link in der Mail)
zeigt:

- **Einordnung** je Regel: was es bedeutet, wann es meist harmlos ist, was jetzt zu tun ist, Befehle zum Kopieren
- **Meldungen** mit jedem Ereignis: Richtung (sicher oder vermutet), Ports, Protokoll, Menge, ob angenommen wurde
- **Gegenstellen**: Reverse-DNS-Name, Netzbetreiber (ASN) und Land, Liste, andere Geräte mit derselben Gegenstelle,
  Links zu AbuseIPDB, Shodan, VirusTotal, URLhaus, ThreatFox (öffnest nur du)
- **Zeitachse**: der gesamte Verkehr des Geräts zehn Minuten davor und danach, Treffer markiert
- **Beleg**: bei Treffern auf Bedrohungslisten die Paketköpfe der Verbindung als pcap für Wireshark, ohne Inhalt
- **Bewertung** (offen, harmlos, bestätigt) und eine Notiz

Netzbetreiber und Land kommen aus der Datenbank von [iptoasn.com](https://iptoasn.com), täglich mit den Listen geladen
(etwa 7 MB, `asn = false` schaltet das ab).

## Module

| Modul | Aufgabe | Nötig? |
|---|---|---|
| fritzbox | Mitschnitt, Geräteliste, ganze Geräte sperren | eine Datenquelle ist Pflicht |
| interface | Mitschnitt am Mirror-Port eines Switches | Alternative |
| dns | eigener DNS-Server: Abfragen sehen, Domains sperren, Sperrlisten | optional |
| adguard | dasselbe über ein vorhandenes AdGuard Home | optional |
| threats | Bedrohungslisten laden, auch ohne Eintrag aktiv | optional |
| mail | Alarme und Berichte | optional |
| webhook | Alarme als JSON, z. B. für Home Assistant | optional |
| fritzfilter | Domains über den DNS-Filter der FRITZ!Box sperren (FRITZ!OS 8.50+), für alle Geräte | optional |

Einzelne Domains sperren geht mit `dns`, `adguard` oder `fritzfilter`. Ist AdGuard Home als Upstream der FRITZ!Box eingetragen (die Geräte fragen die Box), sieht AdGuard nur die Box; CyberHomeGuard erkennt das und nimmt aus dem Mitschnitt, welches Gerät gefragt hat. Welcher Sperrmodus in AdGuard eingestellt ist, spielt keine Rolle. Mit `fritzfilter` stellt CyberHomeGuard eine kleine Liste der gesperrten Domains unter seiner eigenen Adresse bereit; die FRITZ!Box holt sie als eine ihrer DNS-Filterlisten ab. Unter System > FRITZ!Box-DNS-Filter prüft CyberHomeGuard, ob deine Box den Filter hat, und zeigt, wie man die Liste einmalig einbindet. Auf Wunsch enthält sie zusätzlich die komplette Liste HaGeZi Pro (Werbung, Tracking; `hagezi_pro`) und erkannte Bedrohungen (`add_detected`), beides nur im Modus Action. Grenze ist der interne Speicher der Box: Beim Aktualisieren braucht sie kurz etwa das Doppelte der Listengröße. Eigene Module: von `cyberhomeguard.module.Module` ableiten
und mit `[module.name]` und `class = "paket.datei:Klasse"` einbinden.

## Was es nicht kann

- Verschlüsselte Inhalte lesen. Sichtbar sind dort Ziel, Menge, Zeit und die Software-Signatur.
- Ziele benennen, die ihren Namen verstecken (Encrypted Client Hello).
- Einzelne IP-Adressen sperren. Dafür müsste CyberHomeGuard das Gateway sein.
- Verkehr zwischen Geräten im Heimnetz beurteilen.
- Geräte zuverlässig erkennen, die ihre MAC-Adresse wechseln.

Der Mitschnitt nutzt eine Diagnosefunktion der FRITZ!Box ohne offizielle Schnittstelle. Ein Update kann sie ändern.

## Datenschutz

Gespeichert werden Gerät, Ziel, Menge, Zeit, die Befunde oben und als Beleg Paketköpfe, keine Nutzdaten. Trotzdem lässt
sich daraus der Alltag aller im Haushalt ablesen. Mitbewohner sollten davon wissen und zustimmen, Gäste gehören ins
Gastnetz. Die Oberfläche spricht HTTP und gehört nicht ins Internet; von außen nur per VPN. Das Überwachen fremder
Geräte kann je nach Land rechtlich eingeschränkt sein.

## Entwicklung

    python3 -m unittest          # Tests, ohne Netz
    python3 -m cyberhomeguard demo

Die Übersetzungen liegen in `cyberhomeguard/i18n/{en,de,pl}.json`; alle drei brauchen dieselben Schlüssel und
Platzhalter (die Tests prüfen das). Beiträge sind willkommen, siehe [CONTRIBUTING.md](CONTRIBUTING.md).
Sicherheitslücken: siehe [SECURITY.md](SECURITY.md).

## Lizenz

Copyright © 2026 Bartlomiej Wulff. Lizenziert unter der [GNU General Public License v3.0](LICENSE).

CyberHomeGuard ist ein unabhängiges Projekt und nicht mit AVM verbunden. FRITZ!Box ist eine Marke der AVM GmbH. Die
Bedrohungslisten stellen ihre Betreiber unter eigenen Bedingungen bereit; sie werden zur Laufzeit geladen und nicht mit
diesem Projekt verteilt.
