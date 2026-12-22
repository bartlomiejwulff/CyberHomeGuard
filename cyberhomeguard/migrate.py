"""Takes over an installation of Heimwaechter, the predecessor with German names.

Converts the configuration (German keys), copies the database into the English schema and moves the data files.
The old installation is left untouched, so going back is possible.
Old alert texts stay in German; new ones follow the chosen language.
"""
import json
import os
import shutil
import sqlite3
import tomllib

from . import config
from .store import Store

RULES = {"bedrohung": "threat", "bedrohung_gesperrt": "threat_blocked", "verdaechtige_ip": "suspicious_ip",
         "schadmuster": "malware_pattern", "klartext_passwort": "cleartext_password",
         "falsches_protokoll": "wrong_protocol", "dns_tunnel": "dns_tunnel", "klartext_daten": "cleartext_data",
         "zertifikat": "certificate", "software_neu": "new_software", "erreichbar": "reachable",
         "wurm_port": "worm_port", "zufallsnamen": "random_names", "viele_ziele": "many_targets", "takt": "beacon",
         "neues_geraet": "new_device", "strenge_liste": "strict_list", "dns_umgehung": "dns_bypass",
         "tracker": "tracker", "upload": "upload", "neues_ziel": "new_target", "ziel_ohne_dns": "ip_without_dns"}
LEVELS = {"kritisch": "critical", "warnung": "warning", "hinweis": "notice", "info": "info"}
STATES = {"neu": "new", "offen": "open", "erledigt": "done", "gesperrt": "blocked"}
CATEGORIES = {"kamera": "camera", "handy": "phone", "netzwerk": "network", "unbekannt": "unknown"}
BLOCK_STATES = {"aktiv": "active", "fehler": "error", "aufgehoben": "released"}
ORIGINS = {"automatisch": "auto", "Oberfläche": "ui", "Zeitablauf": "timeout"}
ACTIONS = {"melden": "report", "fragen": "ask", "sperren": "block"}
RATINGS = {"offen": "open", "harmlos": "harmless", "bestaetigt": "confirmed"}
INSIGHTS = {"fingerabdruck": "fingerprint", "schadmuster": "malware", "passwort": "password", "falsch": "wrong_protocol",
            "angabe": "personal_data", "abruf": "request", "protokoll": "protocol", "zertifikat": "certificate",
            "zertproblem": "cert_problem"}
EVENT_KEYS = {"art": "kind", "zeit": "time", "richtung": "direction", "sicher": "sure", "grund": "reason",
              "gegenstelle": "remote", "port_aussen": "remote_port", "port_innen": "local_port", "gesendet": "sent",
              "empfangen": "received", "antwort": "answer", "blockiert": "blocked", "anzahl": "count",
              "beispiel": "example", "takt": "interval", "dienst": "service", "ziel": "target", "befund": "finding",
              "gesendet_stunde": "sent_hour", "bisher_max": "previous_max"}
EVENT_VALUES = {"kind": {"verbindung": "connection", "rueckblick": "look_back", "geraet": "device", "menge": "volume"},
                "direction": {"ein": "in", "aus": "out"},
                "answer": {"angenommen": "accepted", "abgewiesen": "refused", "keine": "none"},
                "reason": {"Verbindungsaufbau gesehen": "syn", "bekannter Dienst auf dem Gerät": "service",
                           "aus den Ports geschlossen": "port", "wer zuerst gesendet hat": "first",
                           "nicht bestimmbar": "unknown"}}
VALUES = {"klassen": "categories", "upload_min_mb": "upload_min_mb", "upload_faktor": "upload_factor",
          "ziele_max": "max_targets", "belege": "evidence", "gesperrte_melden": "report_blocked",
          "inhalt_klassen": "content_categories", "sperrdauer_min": "block_minutes"}
SETTINGS = {"modus": "mode", "passwort": "password", "installiert": "installed", "bericht_tag": "report_day",
            "adguard_stand": "adguard_cursor", "adguard_regeln": "adguard_rules", "rueckblick_tag": "look_back_day",
            "sitzungen": "sessions", "ausnahmen": "exceptions"}
FOLDERS = {"bedrohungen": "threats", "belege": "evidence", "listen": "lists"}


def _host(host):
    if host and host.startswith("eingehend · Port "):
        return "~inbound|" + host.rsplit(" ", 1)[1]
    return host


def _event(ev):
    out = {}
    for k, v in ev.items():
        key = rule = EVENT_KEYS.get(k, k)
        if key == "kind" and v in RULES:
            v = RULES[v]
        out[key] = EVENT_VALUES.get(rule, {}).get(v, v) if isinstance(v, str) else v
    return out


def _details(text):
    d = json.loads(text or "{}")
    if "ereignisse" in d:
        d["events"] = [_event(e) for e in d.pop("ereignisse")]
    if "liste" in d:
        d["list"] = d.pop("liste")
    return json.dumps(d)


def convert_db(old_path, new_path):
    """Copies a Heimwaechter database into a new CyberHomeGuard database. Returns the number of alerts copied."""
    if os.path.exists(new_path):
        raise FileExistsError(f"{new_path} already exists")
    src = sqlite3.connect(f"file:{old_path}?mode=ro", uri=True)
    src.row_factory = sqlite3.Row
    have = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    rows = lambda table: src.execute(f"SELECT * FROM {table}").fetchall() if table in have else []
    dst = Store(new_path)
    x = dst.db.execute
    with dst.tx():
        for r in rows("device"):
            x("INSERT INTO device(id,key,mac,ip4,name,hostname,category,category_manual,first_seen,last_seen,learn_until,"
              "strict,protected,muted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (r["id"], "v6:unknown" if r["key"] == "v6:unbekannt" else r["key"], r["mac"], r["ip4"],
               "IPv6" if r["name"] == "IPv6 ohne Zuordnung" else r["name"], r["hostname"],
               CATEGORIES.get(r["klasse"], r["klasse"]), r["klasse_manuell"], r["first_seen"], r["last_seen"],
               r["learn_until"], r["streng"], r["geschuetzt"], r["stumm"]))
        for r in rows("addr"):
            x("INSERT INTO addr VALUES(?,?,?)", tuple(r))
        for r in rows("traffic"):
            x("INSERT INTO traffic(hour,device_id,up,down,conns) VALUES(?,?,?,?,?)", tuple(r))
        for r in rows("target"):
            x("INSERT OR IGNORE INTO target VALUES(?,?,?,?,?,?,?,?)", (r[0], r[1], _host(r[2]), *tuple(r)[3:]))
        for r in rows("baseline"):
            x("INSERT OR IGNORE INTO baseline VALUES(?,?,?,?)", (r["device_id"], _host(r["domain"]), r["first_seen"],
                                                                r["erlaubt"]))
        n = 0
        for r in rows("alert"):
            if r["rule"] not in RULES:
                continue
            keys = r.keys()
            x("INSERT INTO alert(id,ts,last_ts,count,rule,level,device_id,domain,text,state,note,mailed,details,incident) "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (r["id"], r["ts"], r["last_ts"], r["count"], RULES[r["rule"]], LEVELS.get(r["level"], r["level"]),
               r["device_id"], r["domain"], r["text"], STATES.get(r["state"], r["state"]), r["note"], r["mailed"],
               _details(r["details"] if "details" in keys else "{}"),
               r["vorfall"] if "vorfall" in keys and r["vorfall"] else r["id"]))
            n += 1
        for r in rows("block"):
            x("INSERT INTO block VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (r["id"], r["created"], r["until"], r["device_id"], r["domain"], r["module"], r["ip"],
               ORIGINS.get(r["origin"], r["origin"]), r["reason"], BLOCK_STATES.get(r["state"], r["state"]), r["error"]))
        for r in rows("insight"):
            x("INSERT OR IGNORE INTO insight VALUES(?,?,?,?,?,?,?)",
              (r["device_id"], r["host"], INSIGHTS.get(r["kind"], r["kind"]), r["value"], r["first_seen"],
               r["last_seen"], r["count"]))
        for r in rows("rhythm"):
            x("INSERT INTO rhythm VALUES(?,?,?,?)", tuple(r))
        for r in rows("verlauf"):
            x("INSERT OR IGNORE INTO history VALUES(?,?,?,?,?,?,?,?,?,?,?)",
              (r["minute"], r["device_id"], _host(r["host"]), r["remote"], r["port"], r["proto"],
               {"ein": "in", "aus": "out"}.get(r["dir"], r["dir"]), r["up"], r["down"], r["conns"], r["dns"]))
        for r in rows("vorfall"):
            x("INSERT INTO incident VALUES(?,?,?,?)", (r["id"], r["notiz"], RATINGS.get(r["bewertung"], "open"),
                                                      r["geaendert"]))
        for r in rows("beleg"):
            x("INSERT INTO evidence VALUES(?,?,?,?,?)", tuple(r))
        for r in rows("abgefangen"):
            x("INSERT INTO blocked_hit VALUES(?,?,?,?,?)", tuple(r))
        for r in rows("audit"):
            x("INSERT INTO audit VALUES(?,?,?)", (r["ts"], ORIGINS.get(r["who"], r["who"]), r["text"]))
        for r in rows("setting"):
            key, value = r["key"], json.loads(r["value"])
            if key == "regeln":
                key, value = "rules", {RULES[k]: {("enabled" if a == "aktiv" else "action" if a == "aktion" else a):
                                                  ACTIONS.get(b, b) if a == "aktion" else b for a, b in v.items()}
                                       for k, v in value.items() if k in RULES}
            elif key == "werte":
                key, value = "values", {VALUES[k]: ([CATEGORIES.get(c, c) for c in v] if isinstance(v, list) else v)
                                        for k, v in value.items() if k in VALUES}
            else:
                key = SETTINGS.get(key, key)
            x("INSERT OR REPLACE INTO setting VALUES(?,?)", (key, json.dumps(value)))
    src.close()
    dst.db.close()
    return n


def convert_config(old_path, new_path):
    with open(old_path, "rb") as f:
        new = config.convert_old(tomllib.load(f))
    fd = os.open(new_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(config.to_toml(new))
    return new


def run(old_config, new_config, out=print):
    """Converts configuration, database and data files. Returns 0 on success."""
    if os.path.exists(new_config):
        out(f"{new_config} already exists, nothing converted.")
        return 1
    with open(old_config, "rb") as f:
        old = tomllib.load(f)
    old_dir = old.get("allgemein", {}).get("daten", "/var/lib/heimwaechter")
    cfg = convert_config(old_config, new_config)
    out(f"configuration converted: {old_config} -> {new_config}")
    new_dir = cfg["general"].get("data_dir", config.DEFAULTS["general"]["data_dir"])
    os.makedirs(new_dir, exist_ok=True)
    old_db = os.path.join(old_dir, "heimwaechter.db")
    if os.path.exists(old_db):
        n = convert_db(old_db, os.path.join(new_dir, "cyberhomeguard.db"))
        out(f"database converted ({n} alerts): {old_db} -> {new_dir}/cyberhomeguard.db")
    for a, b in FOLDERS.items():
        if os.path.isdir(os.path.join(old_dir, a)) and not os.path.exists(os.path.join(new_dir, b)):
            shutil.copytree(os.path.join(old_dir, a), os.path.join(new_dir, b))
    out("Done. The old installation is untouched; remove it once everything works.")
    return 0
