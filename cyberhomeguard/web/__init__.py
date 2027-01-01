"""Web interface and JSON API. Login required, no external files, no telemetry.

Texts made on the server (alert texts, guidance, module status, errors) are rendered in the language the browser
asks for with the X-Lang header; everything else is translated in the browser (see /i18n/<lang>.json).
"""
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .. import __version__, config, i18n, ipinfo, net, playbook
from ..devices import vendor
from ..names import CATEGORIES, base_domain
from ..policy import AUTO_DOMAIN, UI, PolicyError
from ..rules import DEFAULTS, LEVELS, RANK, RULES, TARGET_FACTOR, TARGET_FLOOR, shown
from ..store import day_start, local_day
from .. import module, transfer, updates

log = logging.getLogger("web")
HERE = os.path.dirname(__file__)
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/app.css": ("app.css", "text/css"), "/icon.svg": ("icon.svg", "image/svg+xml")}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "manifest-src 'self'; form-action 'self'; frame-ancestors {frame}; base-uri 'none'")
SESSION = 30 * 86400
COOKIE = "chg"
RATINGS = ("open", "harmless", "confirmed")


def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()


def setup_code(app):
    """Code for the first setup in the browser, "1234-5678"; None once a password is set. Shown by install.sh,
    `cyberhomeguard setup-code` and in the log, so only someone with access to this computer can set things up."""
    if app.store.get("password"):
        return None
    code = app.store.get("setup_code")
    if not code:
        code = f"{secrets.randbelow(10 ** 8):08d}"
        app.store.set("setup_code", code)
    return f"{code[:4]}-{code[4:]}"


def check_password(pw, stored):
    salt = bytes.fromhex(stored.split("$")[0])
    return hmac.compare_digest(hash_password(pw, salt), stored)


class ApiError(Exception):
    """Carries a translatable message: ApiError("err.key", code, param=...)."""

    def __init__(self, key, code=400, **params):
        super().__init__(key)
        self.key, self.code, self.params = key, code, params


def traffic_type(z):
    """Rough guess from volumes, shown as a guess in the interface (type.<code>)."""
    up, down, n = z["up"], z["down"], max(z["conns"], 1)
    if not up and not down:
        return "dns_only" if z["dns"] else ""
    if down > 20e6 and down > 15 * up:
        return "streaming"
    if up > 2e6 and up > 2 * down:
        return "mostly_sending"
    if n >= 5 and (up + down) / n < 30000:
        return "short_messages"
    return ""


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


NAME = "coalesce(d.name,d.hostname,d.ip4,d.key)"
SEVERITY = "min(CASE a.level WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END), "


def fold_unanswered(targets):
    """Addresses that never answered (scans, dead servers) as one line instead of hundreds."""
    dead = [z for z in targets if _is_ip(z["domain"]) and not z["down"] and not z["dns"] and not z["threat"]]
    if len(dead) < 5:
        return targets
    keep = [z for z in targets if z not in dead]
    keep.append({"domain": f"~unanswered|{len(dead)}", "up": sum(z["up"] for z in dead), "down": 0,
                 "conns": sum(z["conns"] for z in dead), "dns": 0, "blocked": 0, "tracker": False, "threat": None,
                 "hosts": [z["domain"] for z in dead]})
    return keep


class Api:
    def __init__(self, app):
        self.app, self.store = app, app.store
        self._local = threading.local()  # the language is per request, and requests run in parallel threads

    @property
    def lang(self):
        return getattr(self._local, "lang", self.app.lang)

    @lang.setter
    def lang(self, value):
        self._local.lang = value

    def t(self, key, **params):
        return i18n.t(self.lang, key, **params)

    def text(self, stored):
        """Stored message or reference -> text in the requested language."""
        if isinstance(stored, dict):
            return i18n.t(self.lang, stored["k"], **stored.get("p", {})) if "k" in stored else ""
        return i18n.render(stored, self.lang)

    # ---------------------------------------------------------------- reading

    def span(self, q):
        days = {"today": 1, "7": 7, "30": 30}.get(q.get("range", "today"))
        if not days:
            raise ApiError("err.unknown_range")
        first = local_day(time.time()) - days + 1
        return days, first, int(day_start(first) // 3600)

    def coverage_why(self):
        return next((self.text(m.coverage_why) for m in self.app.modules if getattr(m, "coverage_why", "")), "")

    def get_status(self, q):
        e, p = self.app.engine, self.app.policy
        cap = any(hasattr(m, "interface") or m.name == "interface" for m in self.app.modules)
        fault = next((m.capture_state for m in self.app.modules if isinstance(getattr(m, "capture_state", None), dict)
                      and m.capture_state["k"] == "fb.interrupted"), None)
        return {"version": __version__, "update": (new := self.app.updates.available()),
                "update_command": updates.COMMAND.format(v=new) if new else "", "mode": p.mode, "since": e.started, "packets": e.stats["packets"],
                "dns": e.stats["dns"], "lag": round(e.lag, 1), "last_packet": e.last_packet, "capture": cap,
                "fault": self.text(fault) if fault else "",
                "coverage": next((m.coverage for m in self.app.modules if getattr(m, "coverage", None) is not None), None),
                "coverage_why": self.coverage_why(),
                "check": next((m.check for m in self.app.modules if getattr(m, "check", None)), None),
                "setup": self.store.get("setup"), "moved": self.app.moved,
                "learning_days": self.learning_days(),
                "open": self.store.one("SELECT count(*) n FROM alert WHERE state='open'")["n"],
                "new": self.store.one(f"SELECT count(DISTINCT incident) n FROM alert a WHERE {self.wanted()}")["n"],
                "blocks": len(p.active()), "device_blockable": bool(p.blocker(None)),
                "domain_blockable": bool(p.blocker("x.de")), "categories": list(CATEGORIES), "language": self.app.lang,
                "modules": [{"name": m.name, "title": i18n.catalog(self.lang).get("module." + m.name, m.title), "ok": m.ready, "status": self.text(m.status),
                             "abilities": [self.t("ability." + a) for a in m.abilities()]} for m in self.app.modules]}

    def learning_days(self):
        """Days until the learning phase of the installation ends; 0 when done."""
        first = self.store.one("SELECT min(first_seen) t FROM device")["t"]
        if first is None:
            first = time.time()
        left = first + self.app.registry.learn_days * 86400 - time.time()
        return int(-(-left // 86400)) if left > 0 else 0

    def series(self, rows, days, first, hour0):
        if days == 1:
            got = {r["hour"]: r for r in rows}
            return [{"t": h * 3600, "up": got.get(h, {}).get("up", 0), "down": got.get(h, {}).get("down", 0)}
                    for h in range(hour0, int(time.time() // 3600) + 1)]
        got = {}
        for r in rows:
            g = got.setdefault(local_day(r["hour"] * 3600), [0, 0])
            g[0] += r["up"]
            g[1] += r["down"]
        return [{"t": day_start(d), "up": got.get(d, [0, 0])[0], "down": got.get(d, [0, 0])[1]}
                for d in range(first, first + days)]

    def get_overview(self, q):
        days, first, hour0 = self.span(q)
        prev = hour0 - days * 24
        tot = self.store.one("SELECT coalesce(sum(up),0) up, coalesce(sum(down),0) down FROM traffic WHERE hour>=?", hour0)
        # compare only up to the same time of day, otherwise every morning looks like a decline
        same = int(time.time() // 3600) - days * 24
        old = self.store.one("SELECT sum(up) up, sum(down) down FROM traffic WHERE hour>=? AND hour<=?", prev, same)
        rows = self.store.q("SELECT hour, sum(up) up, sum(down) down FROM traffic WHERE hour>=? GROUP BY hour", hour0)
        devices = self.store.q(
            f"SELECT d.id, {NAME} name, d.category, sum(up) up, sum(down) down FROM traffic t JOIN device d "
            "ON d.id=t.device_id WHERE hour>=? GROUP BY d.id ORDER BY up DESC LIMIT 8", hour0)
        return {"up": tot["up"], "down": tot["down"], "up_prev": old["up"], "down_prev": old["down"],
                "series": self.series(rows, days, first, hour0), "devices": devices,
                "targets": self.targets(first, None)[:8],
                "active": self.store.one("SELECT count(DISTINCT device_id) n FROM traffic WHERE hour>=?", hour0)["n"],
                "blocked": self.store.one("SELECT coalesce(sum(blocked),0) n FROM target WHERE day>=?", first)["n"],
                "trackers": self.tracker_count(first),
                "incidents": self.incidents(self.wanted(), 5, severity=True)}

    def tracker_count(self, first):
        from ..names import matches
        hosts = self.store.q("SELECT host, device_id FROM target WHERE day>=? GROUP BY host, device_id", first)
        return len({h["device_id"] for h in hosts if matches(h["host"], self.app.rules.trackers)})

    def targets(self, first, dev):
        from ..names import matches
        out = {}
        for r in self.store.q("SELECT host, sum(up) up, sum(down) down, sum(conns) conns, sum(dns) dns, "
                              "sum(blocked) blocked, count(DISTINCT device_id) devs FROM target WHERE day>=?"
                              + (" AND device_id=?" if dev else "") + " GROUP BY host", first, *([dev] if dev else [])):
            base = base_domain(r["host"])
            o = out.setdefault(base, {"domain": base, "up": 0, "down": 0, "conns": 0, "dns": 0, "blocked": 0,
                                      "hosts": [], "tracker": False, "threat": None})
            for k in ("up", "down", "conns", "dns", "blocked"):
                o[k] += r[k]
            o["hosts"].append(r["host"])
            o["tracker"] |= matches(r["host"], self.app.rules.trackers)
            hit = self.app.threats.host(r["host"]) or (self.app.threats.ip(base) if _is_ip(base) else None)
            o["threat"] = o["threat"] or (hit[0] if hit else None)
        return sorted(out.values(), key=lambda o: (-o["up"], -o["dns"]))

    def get_devices(self, q):
        _, first, hour0 = self.span(q)
        rows = self.store.q(f"SELECT d.*, {NAME} display, coalesce(t.up,0) up, coalesce(t.down,0) down, "
                            "(SELECT count(*) FROM alert a WHERE a.device_id=d.id AND a.state IN ('new','open')) alerts, "
                            "(SELECT count(*) FROM block b WHERE b.device_id=d.id AND b.domain IS NULL AND "
                            "b.state IN ('active','error')) blocked FROM device d LEFT JOIN (SELECT device_id, sum(up) up, "
                            "sum(down) down FROM traffic WHERE hour>=? GROUP BY device_id) t ON t.device_id=d.id "
                            "ORDER BY up DESC, last_seen DESC", hour0)
        return {"devices": rows}

    def get_device(self, q):
        dev_id = int(q["id"])
        d = self.store.one(f"SELECT d.*, {NAME} display FROM device d WHERE id=?", dev_id)
        if not d:
            raise ApiError("err.device_not_found", 404)
        days, first, hour0 = self.span(q)
        d["addresses"] = [r["ip"] for r in self.store.q("SELECT ip FROM addr WHERE device_id=? ORDER BY last_seen DESC "
                                                        "LIMIT 8", dev_id)]
        allowed = {r["domain"]: r["allowed"] for r in self.store.q("SELECT domain, allowed FROM baseline "
                                                                   "WHERE device_id=?", dev_id)}
        blocks = {b["domain"]: b["id"] for b in self.app.policy.active()
                  if b["domain"] or b["device_id"] == dev_id}
        targets = fold_unanswered(self.targets(first, dev_id))[:200]
        info = {}
        beat = {r["domain"]: r["seconds"] for r in self.store.q("SELECT * FROM rhythm WHERE device_id=?", dev_id)}
        for r in self.store.q("SELECT * FROM insight WHERE device_id=? ORDER BY last_seen DESC", dev_id):
            info.setdefault(r["host"], []).append({"kind": r["kind"], "value": i18n.label(r["value"], self.lang),
                                                   "last": r["last_seen"]})
        d["content"] = (d["category"] in self.app.rules.settings()[1]["content_categories"]
                        and d["category"] != "unknown")
        for z in targets:
            z["findings"], z["interval"], z["type"] = (info.get(z["domain"], []), beat.get(z["domain"]),
                                                    None if z["domain"].startswith("~") else traffic_type(z))
            z["allowed"], z["block"] = allowed.get(z["domain"]), blocks.get(z["domain"])
        rows = self.store.q("SELECT hour, up, down FROM traffic WHERE device_id=? AND hour>=?", dev_id, hour0)
        d["profile"], d["vendor"] = self.profile(d), vendor(d["mac"])
        return {"device": d, "targets": targets, "series": self.series(rows, days, first, hour0), "block": blocks.get(None),
                "coverage_why": self.coverage_why(), "incidents": self.incidents("a.device_id=?", 8, dev_id)}

    def profile(self, d):
        """What is normal for the device, and from where on it stands out."""
        now, rules = time.time(), self.app.rules
        val, hour = rules.settings()[1], int(time.time() // 3600)
        usual = rules.usual_targets(d["id"], now)
        up = self.store.one("SELECT max(up) m FROM traffic WHERE device_id=? AND hour>=? AND hour<?", d["id"],
                            hour - 336, hour)["m"] or 0
        ports = [r["port"] for r in self.store.q("SELECT port FROM port WHERE device_id=? AND proto=6 "
                                                 "ORDER BY first_seen LIMIT 40", d["id"])]
        return {"watched": d["category"] in val["categories"] or bool(d["strict"]),
                "learning": now < (d["learn_until"] or 0), "targets": usual,
                "targets_limit": max(TARGET_FLOOR, usual * TARGET_FACTOR) if usual is not None else val["max_targets"],
                "upload": up, "upload_limit": max(val["upload_min_mb"] * 1e6, up * val["upload_factor"]),
                "ports": sorted(ports), "rhythms": self.store.one("SELECT count(*) n FROM rhythm WHERE device_id=?",
                                                                  d["id"])["n"]}

    def alerts(self, where, limit, *args):
        rows = self.store.q(f"SELECT a.*, {NAME} device FROM alert a LEFT JOIN device d ON d.id=a.device_id "
                            f"WHERE {where} ORDER BY a.state='open' DESC, "
                            "CASE a.level WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END * (a.state IN ('new','open')), "
                            "a.last_ts DESC LIMIT " + str(int(limit)), *args)
        for r in rows:
            r["title"] = self.t(f"rule.{r['rule']}.title")
            r["text"], r["note"] = self.text(r["text"]), self.text(r["note"])
            r["scope_domain"] = RULES.get(r["rule"], {}).get("scope") == "target"
        return rows

    def get_alerts(self, q):
        since = time.strftime("%Y-%m-%d", time.localtime(time.time() - 6 * 86400))
        stopped = self.store.q(f"SELECT g.device_id, {NAME} device, g.domain, sum(g.n) n, max(g.last) last FROM blocked_hit g "
                               "LEFT JOIN device d ON d.id=g.device_id WHERE g.day>=? GROUP BY g.device_id, g.domain "
                               "ORDER BY n DESC LIMIT 100", since)
        everything = q.get("filter") == "all"
        below = 0 if everything else self.store.one(
            "SELECT count(DISTINCT incident) n FROM alert a WHERE state='new' AND incident NOT IN "
            f"(SELECT incident FROM alert a WHERE {self.wanted()})")["n"]
        return {"incidents": self.incidents("1=1" if everything else self.wanted(), 200, severity=not everything),
                "blocked": stopped, "below": below}

    def wanted(self):
        """SQL condition for the alerts the user wants to see first: new or open from the chosen level on;
        open ones (a decision is waiting) always."""
        levels = ",".join(f"'{lvl}'" for lvl in shown({**DEFAULTS, **self.store.get("values", {})}))
        return f"(a.state='open' OR (a.state='new' AND a.level IN ({levels})))"

    # ---------------------------------------------------------------- incidents

    def incidents(self, where, limit, *args, severity=False):
        """Summary per incident. where applies to the alerts; an incident counts if one of them matches."""
        where = re.sub(r"(?<![.\w])state", "a.state", where)  # outside the f-string: Python 3.11
        ids = [r["incident"] for r in self.store.q(
            f"SELECT a.incident, max(a.last_ts) t FROM alert a WHERE {where} "
            f"GROUP BY a.incident ORDER BY max(a.state='open') DESC, "
            f"{SEVERITY if severity else ''}"
            f"t DESC LIMIT {int(limit)}", *args)]
        if not ids:
            return []
        rows = self.store.q(f"SELECT a.*, {NAME} device, v.rating, v.note incident_note FROM alert a LEFT JOIN device d ON "
                            f"d.id=a.device_id LEFT JOIN incident v ON v.id=a.incident WHERE a.incident IN "
                            f"({','.join('?' * len(ids))}) ORDER BY a.id", *ids)
        groups = {i: [] for i in ids}
        for r in rows:
            groups[r["incident"]].append(r)
        return self._together([self._summary(i, g) for i, g in groups.items() if g])

    @staticmethod
    def _together(out):
        """The same finding on several devices (e.g. dns.google asked directly) is shown once, with its devices.
        Each device keeps its own incident; critical ones and those waiting for a decision stay on their own."""
        merged, first = [], {}
        for v in out:
            v["devices"], v["ids"] = [{"id": v["device_id"], "name": v["device"], "incident": v["id"]}], [v["id"]]
            key = (v["rule"], tuple(v["targets"])) if (v["alert"] is not None and v["targets"] and not v["open"]
                                                        and v["level"] != "critical") else None
            f = first.get(key) if key else None
            if f is None or v["device_id"] in [d["id"] for d in f["devices"]]:
                if key and f is None:
                    first[key] = v
                merged.append(v)
                continue
            f["devices"] += v["devices"]
            f["ids"] += v["ids"]
            f["first"], f["last"] = min(f["first"], v["first"]), max(f["last"], v["last"])
            f["count"] += v["count"]
            f["alerts"] += v["alerts"]
            f["new"] = f["new"] or v["new"]
        return merged

    def _title(self, top, g):
        title = self.t(f"rule.{top['rule']}.title")
        if len(g) == 1:
            return title
        if len({a["rule"] for a in g}) == 1:
            return self.t("incident.same", n=len(g), title=title)
        return self.t("incident.more", title=title, n=len(g) - 1)

    def _summary(self, vid, g):
        top = min(g, key=lambda a: (RANK.get(a["level"], 9), a["id"]))
        targets = list(dict.fromkeys(a["domain"] for a in g if a["domain"]))
        return {"id": vid, "title": self._title(top, g), "level": top["level"], "rule": top["rule"], "device_id": top["device_id"],
                "device": top["device"], "first": min(a["ts"] for a in g), "last": max(a["last_ts"] for a in g),
                "alerts": len(g), "count": sum(a["count"] for a in g), "targets": targets[:6], "targets_total": len(targets),
                "rules": [{"id": k, "title": self.t(f"rule.{k}.title")} for k in dict.fromkeys(
                    a["rule"] for a in g if a["level"] != "critical")],  # those that can be turned off on the card
                "text": self.text(g[0]["text"]) if len(g) == 1 else "", "open": any(a["state"] == "open" for a in g),
                "new": any(a["state"] == "new" for a in g), "rating": top["rating"] or "open",
                "note": self.text(top["note"]), "alert": top["id"] if len(g) == 1 else None, "state": top["state"],
                "scope_domain": RULES.get(top["rule"], {}).get("scope") == "target", "domain": top["domain"]}

    def get_incident(self, q):
        vid = int(q["id"])
        alerts = self.alerts("a.incident=?", 200, vid)
        if not alerts:
            raise ApiError("err.incident_not_found", 404)
        dev = self.store.one(f"SELECT d.*, {NAME} display FROM device d WHERE id=?", alerts[0]["device_id"]) or {}
        v = self.store.one("SELECT * FROM incident WHERE id=?", vid) or {"note": "", "rating": "open"}
        indicators, guides = {}, {}
        for a in alerts:
            a["details"] = json.loads(a.get("details") or "{}")
            evs = a["details"].get("events", [])
            last = evs[-1] if evs else {}
            if a["rule"] not in guides:
                k = last.get("kind")  # behaviour findings carry ip/port without being a connection
                vals = {"ip": last.get("remote") or (last.get("ip") if k in ("guessing", "scan", "relay") else None),
                        "port": last.get("remote_port") or (last.get("port") if k in ("scan", "port") else None),
                        "lport": last.get("local_port") or (last.get("port") if k == "guessing" else None),
                        "name": a["domain"] if a["domain"] and not a["domain"].startswith("Port ") else last.get("name"),
                        "device": dev.get("display"), "device_ip": dev.get("ip4")}
                guides[a["rule"]] = {"title": a["title"], **playbook.render(a["rule"], vals, self.lang)}
            for x in [a["domain"]] + [e.get("remote") or (e.get("ip") if e.get("kind") in ("guessing", "scan", "relay") else None)
                                      for e in evs]:
                if x and " " not in x and len(indicators) < 8:
                    indicators.setdefault(x, None)
            for e in evs:  # findings may be labels
                if "finding" in e:
                    e["finding"] = i18n.label(e["finding"], self.lang)
                if "service" in e:
                    e["service"] = i18n.label(e["service"], self.lang)
        first = min(a["ts"] for a in alerts)
        last = max(a["last_ts"] for a in alerts)
        top = min(alerts, key=lambda a: (RANK.get(a["level"], 9), a["id"]))
        return {"id": vid, "title": self._title(top, alerts), "device": dev, "alerts": alerts, "guidance": list(guides.values()),
                "note": v["note"], "rating": v["rating"], "first": first, "last": last,
                "remotes": [self.context(x, dev.get("id")) for x in indicators],
                "timeline": self.timeline(dev.get("id"), first, last, set(indicators)),
                "evidence": [{"name": b["indicator"], "packets": b["packets"], "url": f"api/evidence?d={b['device_id']}&i="
                              + urllib.parse.quote(b["indicator"])} for b in self.store.q(
                    f"SELECT * FROM evidence WHERE device_id=? AND indicator IN ({','.join('?' * len(indicators)) or 'NULL'})",
                    dev.get("id"), *indicators)]}

    def context(self, x, dev_id):
        ip = _is_ip(x)
        out = {"value": x, "ip": ip, "links": [{"title": t, "url": u} for t, u in ipinfo.links(x)]}
        if ip:
            out["name"] = ipinfo.reverse(x)
            if self.app.asn:
                out.update(self.app.asn.lookup(x) or {})
            hit = self.app.threats.ip(x)
        else:
            hit = self.app.threats.host(x)
        out["list"] = hit[0] if hit else None
        others = self.store.q(f"SELECT DISTINCT {NAME} n FROM device d WHERE d.id<>? AND d.id IN (SELECT device_id FROM "
                              "history WHERE remote=? OR host=? UNION SELECT device_id FROM target WHERE host=?) LIMIT 10",
                              dev_id, x, x, x)
        out["others"] = [o["n"] for o in others]
        return out

    def timeline(self, dev_id, first, last, marks):
        """What the device did ten minutes before and after the incident."""
        spans = [(first - 600, first + 600)] + ([(last - 600, last + 600)] if last - first > 1200 else [])
        rows = []
        for a, b in spans:
            rows += self.store.q("SELECT * FROM history WHERE device_id=? AND minute BETWEEN ? AND ? ORDER BY minute, "
                                 "up+down DESC LIMIT 250", dev_id, int(a // 60), int(b // 60))
        for r in rows:
            r["hit"] = r["remote"] in marks or r["host"] in marks or base_domain(r["host"]) in marks
        return rows

    def post_incident(self, b):
        vid = int(b["id"])
        if not self.store.one("SELECT 1 FROM alert WHERE incident=?", vid):
            raise ApiError("err.incident_not_found", 404)
        if b.get("rating", "open") not in RATINGS:
            raise ApiError("err.unknown_rating")
        self.store.x("INSERT OR IGNORE INTO incident(id) VALUES(?)", vid)
        if "note" in b:
            self.store.x("UPDATE incident SET note=?, changed=? WHERE id=?", str(b["note"])[:2000], time.time(), vid)
        if "rating" in b:
            self.store.x("UPDATE incident SET rating=?, changed=? WHERE id=?", b["rating"], time.time(), vid)
            if b["rating"] == "harmless":  # that also answers open proposals
                self.store.x("UPDATE alert SET state='done', note=? WHERE incident=? AND state='open'",
                             i18n.msg("note.rejected_by_you"), vid)
                self.store.x("UPDATE alert SET state='done' WHERE incident=? AND state='new'", vid)
        if b.get("action") == "seen":
            self.store.x("UPDATE alert SET state='done' WHERE incident=? AND state='new'", vid)
        return {}

    def evidence(self, q):
        """(file name, path) of an evidence file."""
        b = self.store.one("SELECT * FROM evidence WHERE device_id=? AND indicator=?", int(q["d"]), q["i"])
        if not b:
            raise ApiError("err.evidence_not_found", 404)
        safe = re.sub(r"[^A-Za-z0-9.-]+", "_", q["i"])[:60]
        return f"cyberhomeguard-{safe}.pcap", os.path.join(self.app.data_dir, "evidence", b["file"])

    def get_blocks(self, q):
        rows = self.store.q(f"SELECT b.*, {NAME} device FROM block b LEFT JOIN device d ON d.id=b.device_id "
                            "ORDER BY b.state='released', b.created DESC LIMIT 100")
        for r in rows:
            r["reason"] = self.text(r["reason"])
        log_rows = self.store.q("SELECT * FROM audit ORDER BY ts DESC LIMIT 50")
        for r in log_rows:
            r["who"] = self.t("who." + r["who"]) if r["who"] in ("ui", "auto", "timeout", "system") else r["who"]
            r["text"] = self.text(r["text"])
        return {"blocks": rows, "log": log_rows}

    def get_settings(self, q):
        rules, val = self.app.rules.settings()
        for k, r in rules.items():
            r["title"], r["info"] = self.t(f"rule.{k}.title"), self.t(f"rule.{k}.info")
            r["auto"] = r["scope"] == "device" or k in AUTO_DOMAIN  # may block without asking?
            if r["action"] == "block" and not r["auto"]:
                r["action"] = "ask"
        muted = self.store.q(f"SELECT m.device_id, m.rule, {NAME} device FROM mute m JOIN device d ON d.id=m.device_id "
                             "ORDER BY device, m.rule")
        for m in muted:
            m["title"] = self.t(f"rule.{m['rule']}.title")
        return {"rules": rules, "values": val, "categories": list(CATEGORIES), "muted": muted,
                "exceptions": sorted(self.app.threats.ignore)}

    # ---------------------------------------------------------------- changing

    def post_mode(self, b):
        failed = self.app.policy.set_mode(b.get("mode"))
        return {"failed": len(failed)}

    def post_device(self, b):
        dev = self.store.one("SELECT * FROM device WHERE id=?", int(b["id"]))
        if not dev:
            raise ApiError("err.device_not_found", 404)
        if "name" in b:
            self.store.x("UPDATE device SET name=? WHERE id=?", str(b["name"]).strip()[:60] or None, dev["id"])
        if b.get("category") == "auto":
            self.store.x("UPDATE device SET category_manual=0 WHERE id=?", dev["id"])
        elif "category" in b:
            if b["category"] not in CATEGORIES:
                raise ApiError("err.unknown_category")
            self.store.x("UPDATE device SET category=?, category_manual=1, category_by=NULL WHERE id=?", b["category"], dev["id"])
        if "name" in b or b.get("category") == "auto":
            self.app.registry.classify(dev["id"])
        for k in ("strict", "protected", "muted"):
            if k in b:
                self.store.x(f"UPDATE device SET {k}=? WHERE id=?", int(bool(b[k])), dev["id"])
                if k == "strict" and b[k]:  # approved list = everything seen so far, the learning phase ends
                    self.store.x("UPDATE device SET learn_until=min(learn_until,?) WHERE id=?", time.time(), dev["id"])
        return {}

    def post_target(self, b):
        self.store.x("INSERT INTO baseline VALUES(?,?,?,?) ON CONFLICT(device_id,domain) DO UPDATE SET "
                     "allowed=excluded.allowed", int(b["id"]), str(b["domain"])[:253], time.time(), int(bool(b["allowed"])))
        return {}

    def post_alert(self, b):
        action = b.get("action")
        if action == "all_seen":
            self.store.x("UPDATE alert SET state='done' WHERE state='new'")
        elif action == "seen":
            self.store.x("UPDATE alert SET state='done' WHERE id=? AND state='new'", int(b["id"]))
        elif action == "exception":
            a = self.store.one("SELECT * FROM alert WHERE id=?", int(b["id"]))
            if not a or a["rule"] not in ("threat", "residential_proxy", "suspicious_ip"):
                raise ApiError("err.only_list_hits")
            hit = self.app.threats.host(a["domain"])
            self.app.threats.set_ignore(self.app.threats.ignore | {hit[1] if hit else a["domain"]})
            self.store.x("UPDATE alert SET state='done', note=? WHERE domain=? AND rule=? AND state IN ('new','open')",
                         i18n.msg("note.false_alarm"), a["domain"], a["rule"])
        elif action in ("block", "reject"):
            self.app.policy.decide(int(b["id"]), action == "block", self.minutes(b))
        else:
            raise ApiError("err.unknown_action")
        return {}

    @staticmethod
    def minutes(b):
        m = b.get("minutes")
        if m is None:
            return None
        if not isinstance(m, int) or not 1 <= m <= 525600:
            raise ApiError("err.invalid_duration")
        return m

    def post_block(self, b):
        self.app.policy.block(int(b["id"]), b.get("domain") or None, self.minutes(b), UI)
        return {}

    def post_release(self, b):
        ids = [x["id"] for x in self.app.policy.active()] if b.get("all") else [int(b["id"])]
        bad = [i for i in ids if not self.app.policy.release(i)]
        if bad:
            raise ApiError("err.release_failed", 502)
        return {}

    def post_settings(self, b):
        rules = self.store.get("rules", {})
        for name, ch in b.get("rules", {}).items():
            if name not in RULES:
                raise ApiError("err.unknown_rule")
            new = rules.setdefault(name, {})
            if "action" in ch:
                if ch["action"] not in ("report", "ask", "block"):
                    raise ApiError("err.unknown_action")
                new["action"] = ch["action"]
            for k in ("enabled", "mail"):
                if k in ch:
                    new[k] = bool(ch[k])
        self.store.set("rules", rules)
        val, device_block = self.store.get("values", {}), None
        for k, v in b.get("values", {}).items():
            if k == "device_block":
                device_block = bool(v)
                continue
            if k in ("categories", "content_categories"):
                val[k] = [x for x in v if x in CATEGORIES]
            elif k in ("evidence", "report_blocked"):
                val[k] = bool(v)
            elif k == "notify_from" and v in LEVELS:
                val[k] = v
            elif k in DEFAULTS and isinstance(v, (int, float)) and not isinstance(v, bool) and 1 <= v <= 100000:
                val[k] = v
            else:
                raise ApiError("err.invalid_value")
        self.store.set("values", val)
        if device_block is not None:
            self.app.policy.set_device_block(device_block)
        return {}

    def post_mute(self, b):
        """Turns the alerts of one rule off or on again, for some devices or (without "devices") for all of them."""
        rule, devices, on = b.get("rule"), b.get("devices"), bool(b.get("on"))
        if rule not in RULES:
            raise ApiError("err.unknown_rule")
        with self.store.tx():
            if devices is None:
                self.post_settings({"rules": {rule: {"enabled": not on}}})
            else:
                devices = [int(i) for i in devices]
                for i in devices:
                    if not self.store.one("SELECT 1 FROM device WHERE id=?", i):
                        raise ApiError("err.device_not_found", 404)
                    self.store.x("INSERT OR IGNORE INTO mute VALUES(?,?)" if on else
                                 "DELETE FROM mute WHERE device_id=? AND rule=?", i, rule)
            if on:  # what is already listed is settled too, including open proposals
                where = "" if devices is None else f" AND device_id IN ({','.join('?' * len(devices)) or 'NULL'})"
                self.store.x("UPDATE alert SET state='done', note=CASE state WHEN 'open' THEN ? ELSE note END "
                             f"WHERE rule=? AND state IN ('new','open'){where}", i18n.msg("note.rejected_by_you"), rule,
                             *(devices or []))
        return {}

    def post_exception(self, b):
        self.app.threats.set_ignore(self.app.threats.ignore - {str(b["remove"])})
        return {}

    def post_testmail(self, b):
        """Test mail, with the running mail module or with values from the form that are not saved yet."""
        lang = self.app.lang
        if b.get("values"):
            mc = self._section("module.mail", b["values"])
            try:
                mod = module.load("mail", mc, self.app)
            except ValueError as e:
                raise ApiError("err.mail_incomplete") from e
        else:
            mod = next((m for m in self.app.modules if m.report), None)
            if not mod:
                raise ApiError("err.no_mail")
        try:
            mod.report(i18n.t(lang, "mail.test_subject"), i18n.t(lang, "mail.test_text") + "\n")
        except Exception as e:
            raise ApiError("err.send_failed", 502, error=str(e)[:300]) from e
        return {}

    # ------------------------------------------------------------ settings from the web interface

    def get_config(self, q):
        cfg, sections = self.app.cfg, []
        for sid, fields in config.EDITABLE:
            out = []
            for f in fields:
                path, kind = f[0], f[1]
                if path == "general.update_check" and updates.managed():
                    continue
                v = config.get_path(cfg, path)
                if path.endswith(".enabled"):
                    section = config.get_path(cfg, path.rsplit(".", 1)[0])
                    v = section is not None and section.get("enabled", True)
                elif v is None and path == "module.fritzbox.host":
                    v = net.default_router()  # whatever the home network: 192.168.178.1 is only the factory setting
                elif v is None:
                    v = config.FIELD_DEFAULTS.get(path, False if kind == "bool" else "")
                item = {"path": path, "type": kind}
                if kind == "secret":
                    item.update(value="", set=bool(v) or bool(config.get_path(cfg, path + "_file")))
                else:
                    item["value"] = ", ".join(v) if isinstance(v, list) else v
                if kind == "choice":
                    item["options"] = list(f[2])
                if kind == "int":
                    item["min"], item["max"] = f[2]
                out.append(item)
            sections.append({"id": sid, "fields": out})
        return {"sections": sections, "fritztest": self.fritztest_state()}

    def post_config(self, b):
        values = b.get("values")
        if not isinstance(values, dict) or not values:
            raise ApiError("err.invalid_value")
        before, overlay = self.app.cfg["module"], dict(self.store.get("config", {}))
        for path, v in values.items():
            try:
                v = config.check_value(path, v)
            except config.ConfigError as e:
                raise ApiError("err.invalid_value") from e
            if config.FIELDS[path][1] == "secret" and v == "":
                continue  # empty password field: keep the old one
            overlay[path] = v
        cfg = config.apply_overlay(self.app.file_cfg, overlay)
        touched = {p.split(".")[1] for p in values if p.startswith("module.")}
        for name in touched:
            self._usable(name, cfg["module"].get(name))
        for name in touched:
            if self._leaves(before.get(name), cfg["module"].get(name)):
                self.app.policy.leaving(name)
        self.store.set("config", overlay)
        self.app.cfg = cfg  # in force for good after the restart
        self.app.restart()
        # with the id the web interface can tell the new service from the old one; the demo does not restart
        return {"restart": True, **({} if self.app.restart_hook else {"run": self.app.run_id})}

    def _usable(self, name, mc):
        """Refuses settings a module cannot start with, before they are saved."""
        if not mc or not mc.get("enabled", True):
            return
        try:
            module.load(name, mc, self.app)
        except (ValueError, KeyError) as e:
            raise ApiError({"mail": "err.mail_incomplete", "adguard": "err.url_incomplete",
                            "webhook": "err.url_incomplete"}.get(name, "err.invalid_value")) from e
        except OSError:
            pass  # e.g. a password file that is missing right now

    @staticmethod
    def _leaves(old, new):
        """Is a running module switched off or pointed at another machine?"""
        if not old or not old.get("enabled", True):
            return False
        return not new or not new.get("enabled", True) or any(old.get(k) != new.get(k) for k in ("url", "host"))

    def _section(self, prefix, values):
        """Settings of a section as saved, with the not yet saved values of a form on top."""
        mc = dict(config.get_path(self.app.cfg, prefix) or {})
        for path, v in (values or {}).items():
            if not path.startswith(prefix + "."):
                continue
            try:
                v = config.check_value(path, v)
            except config.ConfigError as e:
                raise ApiError("err.invalid_value") from e
            key = path[len(prefix) + 1:]
            if config.FIELDS[path][1] == "secret":
                if v == "":
                    continue
                mc.pop(key + "_file", None)
            mc[key] = v
        mc["enabled"] = True
        return mc

    def post_fritzcheck(self, b):
        """Can CyberHomeGuard log in to the FRITZ!Box with these details? Quick, without a capture."""
        from ..module import secret
        from ..module.fritzbox import INFO, Client
        mc = self._section("module.fritzbox", b.get("values"))
        c = Client(mc.get("host") or "fritz.box", mc.get("user", ""), secret(mc), mc.get("tr064_port", 49000))
        try:
            info = c.call(INFO, "GetInfo")
            devices = len(c.hosts())
        except Exception as e:
            raise ApiError("err.fritz_failed", 502, error=str(e)[:300]) from e
        return {"model": info.get("NewModelName", ""), "version": info.get("NewSoftwareVersion", ""), "devices": devices}

    def fritztest_state(self):
        job = getattr(self.app, "fritztest", None)
        if job and job.get("running"):
            return {"running": True, "lines": list(job["lines"]), "started": job["started"]}
        return self.store.get("fritztest")

    def post_fritztest(self, b):
        """The same test as `cyberhomeguard test-fritzbox`, started from the web interface (about 3 minutes).
        The own capture is stopped for it; afterwards the service starts anew."""
        job = getattr(self.app, "fritztest", None)
        if job and job.get("running"):
            return self.fritztest_state()
        if not config.get_path(self.app.cfg, "module.fritzbox"):
            raise ApiError("err.no_fritzbox")
        job = self.app.fritztest = {"running": True, "lines": [], "started": time.time()}
        threading.Thread(target=self._fritztest, args=(job,), name="fritztest", daemon=True).start()
        return self.fritztest_state()

    def _fritztest(self, job):
        from .. import probe
        app = self.app
        for m in app.modules:
            if m.name == "fritzbox":
                m.stop()
        time.sleep(getattr(app, "fritztest_pause", 4))  # let the box free the interface
        try:
            code = (getattr(app, "fritztest_run", None) or probe.run)(app.cfg, out=lambda t: job["lines"].extend(str(t).split("\n")))
        except Exception as e:
            job["lines"].append(f"ERROR: {e}")
            code = 1
        text = "\n".join(job["lines"])
        iface = re.search(r'Recommendation: interface = "([^"]+)"', text)
        result = {"running": False, "done": time.time(), "started": job["started"], "code": code, "lines": job["lines"],
                  "interface": iface[1] if iface else None, "acceleration": "packet acceleration inactive" in text}
        self.store.set("fritztest", result)
        job.update(result)
        app.restart()  # capture back on

    def get_transfer(self, q):
        st = self.app.transfer.state
        return {"running": st["running"], "error": self.text(st["error"]) if st["error"] else ""}

    def post_transfer(self, b):
        """Takes over the data of another installation; replaces everything here."""
        try:
            address = transfer.base_url(str(b.get("address", ""))[:300])
        except transfer.TransferError as e:
            raise ApiError(e.key) from e
        self.app.transfer.start(address, str(b.get("password", ""))[:500])
        return {"run": self.app.run_id}

    def post_resume(self, b):
        """This installation works again, after another one had taken over."""
        self.store.set("moved", False)
        self.app.restart()
        return {"run": self.app.run_id}

    def get_fritzfilter(self, q):
        ff = self.app.policy.module("fritzfilter")
        if not ff:
            raise ApiError("err.not_found", 404)
        return ff.state()

    def post_setupdone(self, b):
        self.store.set("setup", "done")
        return {}


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version = "CyberHomeGuard", "", "HTTP/1.1"

    def log_message(self, fmt, *args):
        log.debug(fmt, *args)

    @property
    def lang(self):
        return i18n.pick(self.headers.get("X-Lang") or self.server.api.app.lang)

    def error(self, code, key, **params):
        return self.reply(code, {"error": i18n.t(self.lang, key, **params)})

    def reply(self, code, body, ctype="application/json", extra=()):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype if "pcap" in ctype else ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store" if ctype == "application/json" else "no-cache")
        self.send_header("Content-Security-Policy", CSP.format(frame="'self'" if self.ingress else "'none'"))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    @property
    def ingress(self):
        """Path under which Home Assistant shows the interface in its own page, otherwise empty."""
        path = self.headers.get("X-Ingress-Path", "") if updates.managed() else ""
        return path if re.fullmatch(r"/[A-Za-z0-9_/-]+", path) else ""

    def authed(self):
        c = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
        if not c:
            return False
        return self.server.sessions.get(self.server.key(c.value), 0) > time.time()

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path in STATIC:
            name, ctype = STATIC[path]
            with open(os.path.join(HERE, name), "rb") as f:
                return self.reply(200, f.read(), ctype)
        m = re.fullmatch(r"/i18n/([a-z]{2})\.json", path)
        if m:  # public: only the texts of the interface
            return self.reply(200, i18n.catalog(m[1]), "application/json")
        if path == "/api/evidence":
            if not self.authed():
                return self.error(401, "err.login_needed")
            try:
                name, file = self.server.api.evidence(dict(urllib.parse.parse_qsl(query)))
                with open(file, "rb") as f:
                    data = f.read()
            except (ApiError, KeyError, ValueError, OSError):
                return self.error(404, "err.evidence_not_found")
            return self.reply(200, data, "application/vnd.tcpdump.pcap",
                              [("Content-Disposition", f'attachment; filename="{name}"')])
        if path == "/health":
            return self.reply(200, {"ok": True, "run": self.server.api.app.run_id})
        m = re.fullmatch(r"/blocklist/([A-Za-z0-9_-]{10,64})\.txt", path)
        if m:  # public for the FRITZ!Box, protected by the token in the address
            ff = self.server.api.app.policy.module("fritzfilter")
            if not ff or not hmac.compare_digest(m[1].encode(), (ff.token or "").encode()):
                return self.error(404, "err.not_found")
            ff.fetched(self.client_address[0])
            return self.reply(200, ff.build()[0], "text/plain")
        m = re.fullmatch(r"/api/([a-z]+)", path)
        if not m:
            return self.error(404, "err.not_found")
        self.dispatch("get_" + m[1], dict(urllib.parse.parse_qsl(query)))

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = -1
        if not 0 <= n <= 65536:
            self.close_connection = True
            return self.error(413, "err.too_large")
        raw = self.rfile.read(n)
        # own header: foreign web pages cannot set it without a CORS permission
        if self.headers.get("X-CyberHomeGuard") != "1":
            return self.error(403, "err.rejected")
        try:
            body = json.loads(raw or b"{}")
            assert isinstance(body, dict)
        except (ValueError, AssertionError):
            return self.error(400, "err.invalid_request")
        if self.path == "/api/login":
            return self.login(body)
        if self.path == "/api/setup":
            return self.first_setup(body)
        if self.path in ("/api/export", "/api/handover"):
            return self.move(body)
        if self.path == "/api/logout":
            c = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
            if c:
                self.server.sessions.pop(self.server.key(c.value), None)
                self.server.save()
            return self.reply(200, {})
        m = re.fullmatch(r"/api/([a-z]+)", self.path)
        self.dispatch("post_" + m[1] if m else "", body)

    def dispatch(self, name, arg):
        if not self.authed():
            return self.reply(401, {"error": i18n.t(self.lang, "err.login_needed"),
                                    "configured": bool(self.server.password())})
        fn = getattr(self.server.api, name, None) if name.startswith(("get_", "post_")) else None
        if not fn:
            return self.error(404, "err.not_found")
        self.server.api.lang = self.lang
        try:
            result = fn(arg)
        except (ApiError, PolicyError) as e:
            return self.reply(getattr(e, "code", 409), {"error": i18n.t(self.lang, e.key, **e.params)})
        except (KeyError, ValueError, TypeError):
            return self.error(400, "err.invalid_request")
        except Exception:
            log.exception("error in %s", name)
            return self.error(500, "err.internal")
        try:
            self.reply(200, result)
        except BrokenPipeError:
            pass

    def too_many(self):
        srv, ip = self.server, self.client_address[0]
        with srv.lock:
            tries = [t for t in srv.tries.get(ip, []) if time.time() - t < 300]
            if len(tries) >= 5:
                return True
            srv.tries[ip] = tries + [time.time()]
        return False

    def first_setup(self, body):
        """First setup in the browser: setup code from the installation, then the own password."""
        srv = self.server
        if srv.password():
            return self.error(409, "err.already_set_up")
        if self.too_many():
            return self.error(429, "err.too_many_tries")
        code, given = srv.store.get("setup_code"), re.sub(r"\D", "", str(body.get("code", "")))[:20]
        if not code or not hmac.compare_digest(given.encode(), code.encode()):
            return self.error(403, "err.wrong_code")
        pw = str(body.get("password", ""))
        if not 10 <= len(pw) <= 500:
            return self.error(400, "err.password_short")
        app = srv.api.app
        if body.get("language") in config.LANGUAGES:
            overlay = dict(srv.store.get("config", {}), **{"general.language": body["language"]})
            srv.store.set("config", overlay)
            app.lang = app.cfg["general"]["language"] = body["language"]
        srv.store.set("password", hash_password(pw))
        srv.store.set("setup", "running")
        srv.store.set("setup_code", None)
        log.info("set up in the browser")
        self.start_session()

    def wrong_password(self, body):
        """Answers and returns True unless the password is right."""
        stored = self.server.password()
        if not stored:
            self.error(409, "err.no_password")
        elif self.too_many():
            self.error(429, "err.too_many_tries")
        elif not check_password(str(body.get("password", ""))[:500], stored):
            self.error(403, "err.wrong_password")
        else:
            with self.server.lock:
                self.server.tries.pop(self.client_address[0], None)
            return False
        return True

    def login(self, body):
        if not self.wrong_password(body):
            self.start_session()

    def move(self, body):
        """For the installation that takes over. The data contains the passwords of the FRITZ!Box and the mailbox, so a
        session is not enough: the password is asked for each time."""
        app = self.server.api.app
        if self.wrong_password(body):
            return
        if self.path == "/api/handover":
            app.store.set("moved", True)
            log.info("another installation took over, pausing")
            self.reply(200, {})
            return app.restart()
        if not self.server.exporting.acquire(blocking=False):
            return self.error(429, "err.too_many_tries")
        path = transfer.temp_name(app.data_dir)
        try:
            transfer.pack(app, path)
            with open(path, "rb") as f:
                self.send_response(200)
                self.send_header("Content-Type", "application/gzip")
                self.send_header("Content-Length", str(os.path.getsize(path)))
                self.send_header("Cache-Control", "no-store")
                self.send_header(transfer.VERSION_HEADER, __version__)
                self.send_header(transfer.RUN_HEADER, app.run_id)
                self.end_headers()
                shutil.copyfileobj(f, self.wfile, 1 << 20)
        except (OSError, sqlite3.Error) as e:
            log.warning("data could not be handed over: %s", e)
            self.close_connection = True
        finally:
            self.server.exporting.release()
            if os.path.exists(path):
                os.remove(path)

    def start_session(self):
        srv, ip = self.server, self.client_address[0]
        token = secrets.token_urlsafe(32)
        with srv.lock:
            srv.tries.pop(ip, None)
            srv.sessions[srv.key(token)] = time.time() + SESSION
        srv.save()
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        self.reply(200, {}, extra=[("Set-Cookie", f"{COOKIE}={token}; Path={self.ingress}/; HttpOnly; SameSite=Strict; "
                                                  f"Max-Age={SESSION}{secure}")])


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, app):
        w = app.cfg["web"]
        super().__init__((w["listen"], w["port"]), Handler)
        self.api, self.store, self.lock, self.tries = Api(app), app.store, threading.Lock(), {}
        self.exporting = threading.Lock()
        self.sessions = {k: v for k, v in self.store.get("sessions", {}).items() if v > time.time()}
        if code := setup_code(app):
            log.info("not set up yet: open the web interface and enter the setup code %s", code)

    def handle_error(self, request, client_address):
        """A client that hangs up is no error. The watchdog of Home Assistant does so on every check: it only looks at
        the status and closes the connection before the answer is read."""
        if isinstance(sys.exception(), ConnectionError):
            log.debug("%s hung up", client_address[0])
        else:
            log.exception("error in a request from %s", client_address[0])

    def password(self):
        return self.store.get("password")

    def key(self, token):
        # depends on the password: changing it invalidates all old logins
        return hashlib.sha256(f"{token}|{self.password()}".encode()).hexdigest()

    def save(self):
        with self.lock:
            self.sessions = {k: v for k, v in self.sessions.items() if v > time.time()}
            self.store.set("sessions", self.sessions)
