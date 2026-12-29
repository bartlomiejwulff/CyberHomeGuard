# CyberHomeGuard

*[Deutsch](#deutsch) below.*

## Setting up

1. Start the app. The first start shows a **setup code** under **Log** ("not set up yet ... enter the setup code").
2. Open **CyberHomeGuard** in the sidebar (switch on "Show in sidebar") or "Open web UI" and enter the code.
3. The assistant asks for a password, the FRITZ!Box and mail, and explains how to create the FRITZ!Box user.

There is nothing to set on the "Configuration" page of Home Assistant. Everything is under System > Settings in CyberHomeGuard.

## Moving from another installation

1. Update the old installation to version 0.9.19 or newer and leave it running.
2. In the assistant of the app (or under System > Settings > Moving) open "Take over the data of another installation" and
   enter the address and password of the old one. Devices, history, alerts, blocks and settings come along.
3. The old installation pauses by itself. Once everything works, remove it there with `sudo ./uninstall.sh`.

If you use the DNS filter of the FRITZ!Box, enter the new address of the list there.

## Updates

Switch on **Auto update** on the page of this app and Home Assistant installs new versions by itself. Without it, Home
Assistant shows an update that you confirm.

## Good to know

- Only one CyberHomeGuard per FRITZ!Box: the box allows one capture per interface. Stop another installation first.
- Port 8090 must be free. The web interface is also at `http://<address of Home Assistant>:8090`, protected by your
  password. Do not open this port to the internet.
- The own DNS server and capturing on a mirror port are only available in the normal installation.
- Home Assistant stops the app for a moment while it makes a backup. Settings and recordings are part of the backup.

Help and questions: [github.com/bartlomiejwulff/CyberHomeGuard](https://github.com/bartlomiejwulff/CyberHomeGuard/issues).
License: GPL-3.0.

---

# Deutsch

## Einrichten

1. Die App starten. Beim ersten Start steht unter **Protokoll** ein **Einrichtungscode** ("enter the setup code").
2. **CyberHomeGuard** in der Seitenleiste öffnen ("In Seitenleiste anzeigen" einschalten) oder auf "Benutzeroberfläche
   öffnen" tippen und den Code eingeben.
3. Der Assistent fragt nach Passwort, FRITZ!Box und Mail und erklärt, wie man den FRITZ!Box-Benutzer anlegt.

Auf der Seite "Konfiguration" von Home Assistant gibt es nichts einzustellen. Alles steht in CyberHomeGuard unter
System > Einstellungen.

## Von einer anderen Installation umziehen

1. Die alte Installation auf Version 0.9.19 oder neuer aktualisieren und laufen lassen.
2. Im Assistenten der App (oder unter System > Einstellungen > Umzug) "Daten einer anderen Installation übernehmen"
   öffnen, Adresse und Passwort der alten eingeben. Geräte, Verlauf, Alarme, Sperren und Einstellungen kommen mit.
3. Die alte Installation hält von selbst an. Wenn alles läuft, dort mit `sudo ./uninstall.sh` entfernen.

Wer den DNS-Filter der FRITZ!Box nutzt, trägt dort die neue Adresse der Liste ein.

## Updates

Auf der Seite dieser App **Automatische Updates** einschalten, dann installiert Home Assistant neue Versionen selbst.
Ohne das zeigt Home Assistant ein Update an, das du bestätigst.

## Gut zu wissen

- Nur ein CyberHomeGuard pro FRITZ!Box: Die Box erlaubt einen Mitschnitt pro Schnittstelle. Eine andere Installation
  vorher anhalten.
- Port 8090 muss frei sein. Die Oberfläche ist auch unter `http://<Adresse von Home Assistant>:8090` erreichbar,
  geschützt durch dein Passwort. Diesen Port nicht ins Internet öffnen.
- Den eigenen DNS-Server und den Mitschnitt an einem Mirror-Port gibt es nur in der normalen Installation.
- Für ein Backup hält Home Assistant die App kurz an. Einstellungen und Aufzeichnungen sind im Backup enthalten.
