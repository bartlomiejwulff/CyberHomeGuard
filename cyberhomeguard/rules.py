"""Detecting what stands out. Decides only WHETHER something stands out; what happens is up to policy.py.

Titles, descriptions and alert texts are in the translations: rule.<id>.title, rule.<id>.info, alert.*
"""
import json
import logging
import time

from .i18n import msg
from .store import local_day
from .names import DOH_HOSTS, RESOLVER_IPS, TRACKERS, base_domain, is_ip_label, matches

log = logging.getLogger("rules")

# action: report = alert only | ask = propose a block | block = block right away (action mode only)
# scope: target = only this domain for the device | device = disconnect the whole device from the internet
_R = lambda level, action, scope, mail: dict(level=level, action=action, scope=scope, mail=mail)
RULES = {
    "threat": _R("critical", "ask", "target", True),
    "residential_proxy": _R("critical", "ask", "device", True),
    "threat_blocked": _R("info", "report", "device", False),
    "suspicious_ip": _R("warning", "report", "device", True),
    "malware_pattern": _R("critical", "ask", "device", True),
    "cleartext_password": _R("warning", "report", "target", True),
    "wrong_protocol": _R("warning", "report", "target", True),
    "dns_tunnel": _R("warning", "report", "device", True),
    "cleartext_data": _R("info", "report", "target", False),
    "certificate": _R("info", "report", "target", False),
    "new_software": _R("info", "report", "device", False),
    "reachable": _R("info", "report", "device", True),
    "worm_port": _R("warning", "report", "device", True),
    "random_names": _R("warning", "report", "device", True),
    "many_targets": _R("warning", "report", "device", True),
    "beacon": _R("info", "report", "target", False),
    "new_device": _R("info", "report", "device", True),
    "strict_list": _R("critical", "ask", "target", True),
    "dns_bypass": _R("warning", "report", "device", True),
    "tracker": _R("info", "ask", "target", False),
    "upload": _R("warning", "report", "device", True),
    "new_target": _R("info", "report", "target", False),
    "ip_without_dns": _R("info", "report", "device", False),
    "scan": _R("warning", "report", "device", True),
    "password_guessing": _R("warning", "report", "device", True),
    "upload_new_target": _R("warning", "report", "target", True),
    "new_port": _R("info", "report", "device", False),
}
LEVELS = ("critical", "warning", "info")  # before 0.9.3 there was also "notice"; it is "info" now
RANK = {lvl: i for i, lvl in enumerate(LEVELS)}


def shown(values):
    """Levels the user wants to hear about: from "notify_from" up (critical first)."""
    limit = RANK.get(values.get("notify_from", "warning"), 1)
    return [lvl for lvl in LEVELS if RANK[lvl] <= limit]
DEFAULTS = {"categories": ["tv", "iot", "camera", "unknown"], "upload_min_mb": 50, "upload_factor": 3,
            "max_targets": 150, "evidence": True, "report_blocked": False, "content_categories": ["tv", "iot", "camera"],
            "block_minutes": 60, "new_target_upload_mb": 20, "notify_from": "warning",
            "device_block": False}
BLOCKED_PER_DAY, BLOCKED_DOMAINS = 30, 3  # from here on, blocked attempts by a watched device are worth a notice
# Normal behaviour: a device's own usual number of addresses per hour counts once it has this many hours of history.
# From then on an alert comes at TARGET_FACTOR times its usual maximum, but not below TARGET_FLOOR.
HISTORY_HOURS, TARGET_FACTOR, TARGET_FLOOR = 48, 3, 40
# People surf with these, and the router asks for everybody in the house: a target it never used before is everyday life.
ALWAYS_NEW = ("phone", "computer", "network")
MANY_PROGRAMS = ("phone", "computer", "server")  # every app, package or container brings its own way of connecting: a new one is no news either
SOFTWARE_LEARN = 7 * 86400  # counts from the first signature: content analysis may be switched on after the learning phase
PORTS_LEARN = 7 * 86400  # devices that already existed before ports were recorded learn their ports this long
QUIET_PORTS = {53, 80, 443, 853}
BROWSED = {80, 8080}  # for computers and phones, unanswered web ports are no scan  # new use of these is no news (DNS has its own rule)


class Rules:
    def __init__(self, store, policy, trackers=()):
        self.store, self.policy = store, policy
        self.trackers = TRACKERS | {t.lower() for t in trackers}
        self.sent = {}  # (device, target, day) -> bytes at the last alert about uploads to a new target
        self.is_proxy = self.ignored = lambda name: False  # proxy server? marked as a false alarm? (set by the app)
        self.cut_off = lambda dev: False  # device without internet in the router (set by the app)

    def settings(self):
        rules = self.store.get("rules", {})
        merged = {k: {**v, "enabled": True, **rules.get(k, {})} for k, v in RULES.items()}
        return merged, {**DEFAULTS, **self.store.get("values", {})}

    def new_device(self, dev, now):
        start = self.store.get("installed")
        if start is None:
            self.store.set("installed", start := now)
        if now - start < 86400:
            return  # on the first day every device is new, that would only be noise
        name = dev["name"] or dev["hostname"] or dev["ip4"] or dev["key"]
        detail = ", ".join(x for x in (dev["ip4"], dev["mac"]) if x)
        self._alert("new_device", dev, None, msg("alert.new_device", name=name, detail=detail), now,
                    ev={"kind": "device", "ip": dev["ip4"], "mac": dev["mac"], "name": dev["hostname"]})

    # ------------------------------------------------------------ threats

    def threats(self, hits, now):
        """List hits apply to every device and right away, without a learning phase."""
        if not hits:
            return
        rules, val = self.settings()
        for dev_id, kind, indicator, (source, extra), port, name, blocked, way, ev in hits:
            more = {"list": source}
            d = self.store.one("SELECT * FROM device WHERE id=?", dev_id)
            if not d:
                continue
            if kind == "domain":
                if blocked and port == 53 and not val["report_blocked"]:
                    self._stopped(d, indicator, ev, now, rules, val)  # a filter took care of it: only count
                    continue
                if self.is_proxy(indicator) and not blocked:
                    self._alert("residential_proxy", d, indicator, msg(
                        "alert.proxy_lookup" if port == 53 else "alert.proxy_server", target=indicator), now, rules, ev, more)
                    continue
                key = "alert.threat_lookup" if port == 53 else "alert.threat_connection"
                self._alert("threat", d, indicator, msg(key + ("_blocked" if blocked else ""), target=indicator,
                                                        list=source), now, rules, ev, more)
                continue
            if way.startswith("in-"):
                continue  # refused or unanswered access from outside: background noise of the internet
            if way == "in" and self.cut_off(d):
                continue  # the device answered, but the router keeps its answers inside (UDP gives no sign of it)
            if way == "in":
                # Access from outside is collected per port, otherwise every new scanner IP gives its own alert
                self._alert("suspicious_ip", d, f"Port {port}", msg("alert.listed_inbound", port=port, ip=indicator,
                                                                    list=source), now, rules, ev, more)
                continue
            text = msg("alert.ip_out" if way == "out" else "alert.ip_out_guess", ip=indicator, port=port,
                       name=f" ({name})" if name else "", list=source)
            if extra:
                self._alert("threat", d, indicator, text, now, rules, ev, more)
            elif self.store.one("SELECT count(*) n FROM alert WHERE rule='suspicious_ip' AND device_id=? AND ts>?",
                                dev_id, now - 86400)["n"] < 10:  # file sharing and the like would hit hundreds
                self._alert("suspicious_ip", d, indicator, text, now, rules, ev, more)

    def _stopped(self, d, domain, ev, now, rules, val):
        day = time.strftime("%Y-%m-%d", time.localtime(now))
        self.store.x("INSERT INTO blocked_hit VALUES(?,?,?,?,?) ON CONFLICT(day,device_id,domain) DO UPDATE SET "
                     "n=n+excluded.n, last=max(last,excluded.last)", day, d["id"], domain, int(ev.get("count", 1)), now)
        if d["category"] not in val["categories"] and not d["strict"]:
            return
        s = self.store.one("SELECT sum(n) n, count(*) k FROM blocked_hit WHERE day=? AND device_id=?", day, d["id"])
        if s["n"] >= BLOCKED_PER_DAY or s["k"] >= BLOCKED_DOMAINS:
            names = [r["domain"] for r in self.store.q("SELECT domain FROM blocked_hit WHERE day=? AND device_id=? "
                                                       "ORDER BY n DESC LIMIT 3", day, d["id"])]
            self._alert("threat_blocked", d, None, msg("alert.threat_blocked", n=s["n"], domains=s["k"], examples=names),
                        now, rules, ev)

    def reachable(self, found, now):
        rules, _ = self.settings()
        for dev_id, port, ev in found:
            d = self.store.one("SELECT * FROM device WHERE id=?", dev_id)
            if d and not self.cut_off(d) and not self.store.one(
                    "SELECT 1 FROM alert WHERE rule='reachable' AND device_id=? AND domain=?", dev_id, f"Port {port}"):
                self._alert("reachable", d, f"Port {port}", msg("alert.reachable", port=port, remote=ev["remote"]),
                            now, rules, ev)

    def past_threat(self, dev_id, host, hit, when, only_blocked):
        """Hit in old data; each only once. Returns 1 if new."""
        d = self.store.one("SELECT * FROM device WHERE id=?", dev_id)
        rule = "residential_proxy" if self.is_proxy(host) and not only_blocked else "threat"
        if not d or self.store.one("SELECT 1 FROM alert WHERE rule=? AND device_id=? AND domain=?", rule, dev_id, host):
            return 0
        if only_blocked and not self.settings()[1]["report_blocked"]:
            return 0  # blocked back then: no contact, no finding
        day = time.strftime("%Y-%m-%d", time.localtime(when))
        self._alert(rule, d, host, msg("alert.look_back" + ("_blocked" if only_blocked else ""), day=day, target=host,
                                           list=hit[0]), time.time(),
                    ev={"kind": "look_back", "time": when, "name": host}, extra={"list": hit[0]})
        return 1

    def behaviour(self, found, dns_ok, now):
        if not found:
            return
        rules, val = self.settings()
        devs = {d["id"]: d for d in self.store.q("SELECT * FROM device")}
        for dev_id, rule, target, info in found:
            d = devs.get(dev_id)
            if not d:
                continue
            watched = d["category"] in val["categories"] or d["strict"]
            ev = {"kind": rule, **{k: v for k, v in info.items() if k != "name"}, **({"target": target} if target else {})}
            if rule == "beacon" and info["name"]:
                self.store.x("INSERT INTO rhythm VALUES(?,?,?,?) ON CONFLICT(device_id,domain) DO UPDATE SET "
                             "seconds=excluded.seconds, last_seen=excluded.last_seen", d["id"], target, info["interval"], now)
            if rule == "many_targets":
                self.store.x("INSERT INTO traffic(hour,device_id,remotes) VALUES(?,?,?) ON CONFLICT(hour,device_id) "
                             "DO UPDATE SET remotes=max(remotes,excluded.remotes)", int(now // 3600), d["id"], info["count"])
            if rule == "port":
                self._port(d, info["port"], target, watched, now, rules)
            elif rule == "scan":
                if self.policy.is_blocked(d["id"], None):
                    continue  # cut off by us: whatever it tries stays unanswered
                if info.get("port") in BROWSED and not watched:
                    continue  # browsers and crawlers run into dead web servers; devices with a fixed purpose do not
                if "hosts" in info:
                    text = msg("alert.scan_hosts", n=info["hosts"], port=info["port"], examples=info["examples"])
                else:
                    text = msg("alert.scan_ports", n=info["ports"], target=target, examples=info["examples"])
                self._alert(rule, d, target, text, now, rules, ev)
            elif rule == "guessing":
                self._alert("password_guessing", d, target, msg("alert.password_guessing", n=info["count"],
                                                                 ip=info["ip"], port=info["port"]), now, rules, ev)
            elif rule == "dns_tunnel":
                self._alert(rule, d, target, msg("alert.dns_tunnel", n=info["count"], target=target, bytes=info["bytes"]),
                            now, rules, ev)
            elif rule == "relay":
                if not any(map(self.ignored, info["names"] + info["servers"])):
                    server = info["names"][0]
                    self._alert("residential_proxy", d, server, msg(
                        "alert.proxy_relay", n=info["hosts"], received=info["received"], sent=info["sent"], target=server),
                        now, rules, {"kind": rule, "name": server, "ip": info["server"], "hosts": info["hosts"],
                                     "fetched": info["received"], "passed_on": info["sent"]})
            elif rule == "random_names":
                self._alert(rule, d, None, msg("alert.random_names", n=info["count"], example=info["example"]),
                            now, rules, ev)
            elif not watched:
                continue
            elif rule == "many_targets":
                usual = self.usual_targets(d["id"], now)
                if usual is None and info["count"] > val["max_targets"]:
                    self._alert(rule, d, None, msg("alert.many_targets", n=info["count"]), now, rules, ev)
                elif usual is not None and info["count"] > max(TARGET_FLOOR, usual * TARGET_FACTOR):
                    self._alert(rule, d, None, msg("alert.many_targets_usual", n=info["count"], usual=usual), now,
                                rules, {**ev, "usual": usual})
            elif rule == "worm_port":  # per port: a worm tries thousands of addresses, that is one finding
                self._alert(rule, d, f"Port {info['port']}", msg("alert.worm_port", target=target, port=info["port"],
                                                                 service=info["service"]), now, rules, ev)
            elif rule == "beacon" and self._unfamiliar(d, target, info["name"], dev_id in dns_ok):
                s = info["interval"]
                key, n = ("alert.beacon_s", round(s)) if s < 120 else ("alert.beacon_min", round(s / 60))
                self._alert(rule, d, target, msg(key, n=n, target=target, port=info["port"]), now, rules, ev)

    def usual_targets(self, dev_id, now):
        """Most addresses per hour in the last two weeks; None while there is too little history."""
        hour = int(now // 3600)
        r = self.store.one("SELECT count(*) n, max(remotes) m FROM traffic WHERE device_id=? AND hour>=? AND hour<? "
                           "AND remotes>0", dev_id, hour - 336, hour)
        return r["m"] if r["n"] >= HISTORY_HOURS else None

    def _port(self, d, port, host, watched, now, rules):
        """A device's outgoing TCP ports. Devices of a fixed purpose use the same few; a new one can mean new code."""
        if self.store.one("SELECT 1 FROM port WHERE device_id=? AND proto=6 AND port=?", d["id"], port):
            self.store.x("UPDATE port SET last_seen=? WHERE device_id=? AND proto=6 AND port=?", now, d["id"], port)
            return
        self.store.x("INSERT INTO port VALUES(?,6,?,?,?)", d["id"], port, now, now)
        since = self.store.get("ports_since")
        if since is None:
            self.store.set("ports_since", since := now)
        if watched and now > max(d["learn_until"] or 0, since + PORTS_LEARN) and port not in QUIET_PORTS:
            self._alert("new_port", d, f"Port {port}", msg("alert.new_port", port=port, target=host), now, rules,
                        {"kind": "port", "port": port, "name": host})

    def insights(self, found, now):
        """Stores findings from the content and alerts where needed."""
        if not found:
            return
        rules, _ = self.settings()
        devs = {d["id"]: d for d in self.store.q("SELECT * FROM device")}
        where = lambda host, port: f"{host}, Port {port}" if port not in (80, 443) else host
        for dev_id, host, port, inbound, kind, value, flow in found:
            ev = {**flow, "finding": value}
            d = devs.get(dev_id)
            if not d:
                continue
            base = base_domain(host)
            fresh = not self.store.one("SELECT 1 FROM insight WHERE device_id=? AND host=? AND kind=? AND value=?",
                                       dev_id, base, kind, value)
            new_core = False
            if fresh and kind == "fingerprint":
                # Only the stable part is compared: protocol and ciphers
                core = value.split("_")[1]
                seen = self.store.q("SELECT value, min(first_seen) t FROM insight WHERE device_id=? AND kind='fingerprint' "
                                    "GROUP BY value", dev_id)
                new_core = core not in {r["value"].split("_")[1] for r in seen}
                if (new_core and seen and d["category"] not in MANY_PROGRAMS
                        and now > max(d["learn_until"], min(r["t"] for r in seen) + SOFTWARE_LEARN)):
                    self._alert("new_software", d, core, msg("alert.new_software", value=value, host=host), now, rules, ev)
            n = self.store.one("SELECT count(*) n FROM insight WHERE device_id=? AND host=? AND kind=?", dev_id, base, kind)["n"]
            if not fresh or n < 25 or new_core:  # a signature that is not kept would be reported as new every day
                self.store.x("INSERT INTO insight VALUES(?,?,?,?,?,?,1) ON CONFLICT(device_id,host,kind,value) DO UPDATE "
                             "SET last_seen=excluded.last_seen, count=count+1", dev_id, base, kind, value, now, now)
            if kind == "malware":
                self._alert("malware_pattern", d, None if inbound else base,
                            msg("alert.malware_in" if inbound else "alert.malware_out", value=value,
                                where=where(host, port)), now, rules, ev)
            elif kind == "password" and not inbound:
                self._alert("cleartext_password", d, base, msg("alert.cleartext_password", where=where(host, port),
                                                               value=value), now, rules, ev)
            elif kind == "wrong_protocol":
                self._alert("wrong_protocol", d, base, msg("alert.wrong_protocol", value=value, host=host, port=port),
                            now, rules, ev)
            elif kind == "personal_data":
                kinds = [r["value"] for r in self.store.q("SELECT value FROM insight WHERE device_id=? AND host=? AND "
                                                          "kind='personal_data' ORDER BY value", dev_id, base)]
                self._alert("cleartext_data", d, base, msg("alert.cleartext_data", host=host, kinds=kinds), now, rules, ev)
            elif kind == "cert_problem":
                self._alert("certificate", d, base, msg("alert.certificate", where=where(host, port), value=value),
                            now, rules, ev)

    def _unfamiliar(self, d, target, named, dns_visible):
        if not named:
            return dns_visible
        row = self.store.one("SELECT first_seen FROM baseline WHERE device_id=? AND domain=?", d["id"], target)
        return not row or row["first_seen"] > d["learn_until"]

    def evaluate(self, events, dns_ok, now):
        rules, val = self.settings()
        devs = {d["id"]: d for d in self.store.q("SELECT * FROM device")}
        per_dev = {}
        for e in events:
            per_dev.setdefault(e.device, []).append(e)
        for dev_id, evs in per_dev.items():
            d = devs.get(dev_id)
            if not d:
                continue
            known = {r["domain"]: r["allowed"] for r in
                     self.store.q("SELECT domain, allowed FROM baseline WHERE device_id=?", dev_id)}
            watched = d["category"] in val["categories"] or d["strict"]
            for e in evs:
                self._event(d, e, known, watched, dev_id in dns_ok, now, rules)
            if watched and now > d["learn_until"]:
                self._upload(d, now, val, rules)
                self._upload_new_target(d, now, val, rules)

    def _event(self, d, e, known, watched, dns_ok, now, rules):
        if e.src in ("blocked", "unanswered"):  # no contact; somebody on the internet knocks on every address
            return
        base, raised, ev = base_domain(e.host), False, event_detail(e)
        if watched and e.remote and not e.inbound and (
                e.port in (53, 853) or (e.port == 443 and e.remote in RESOLVER_IPS) or matches(e.host, DOH_HOSTS)):
            key = {53: "alert.dns_bypass_plain", 853: "alert.dns_bypass_dot"}.get(e.port, "alert.dns_bypass_doh")
            self._alert("dns_bypass", d, e.host, msg(key, host=e.host), now, rules, ev)
            raised = True
        if watched and e.remote and matches(e.host, self.trackers):
            # only a real connection: a lookup alone is no contact, and a filter may have answered it emptily
            # (AdGuard does so for HTTPS/SVCB lookups, type 65); if it was answered, the connection follows
            self._alert("tracker", d, e.host, msg("alert.tracker", host=e.host), now, rules, ev)
            raised = True

        if e.remote and not e.inbound and e.proto == 6 and not e.down:
            return  # nobody answered: no contact with a target (attempts like these are counted as scans)
        if base in known:
            if d["strict"] and not known[base]:
                self._strict(d, base, now, rules, ev)
            return
        learning = now < d["learn_until"]
        known[base] = allowed = int(learning or not d["strict"])
        self.store.x("INSERT OR IGNORE INTO baseline VALUES(?,?,?,?)", d["id"], base, now, allowed)
        if learning:
            return
        if d["strict"]:
            self._strict(d, base, now, rules, ev)
        elif raised:
            return  # already reported with a more precise reason
        elif watched and not e.inbound and is_ip_label(base) and dns_ok and e.src is None:
            if e.port not in (53, 123, 853):
                self._alert("ip_without_dns", d, base, msg("alert.ip_without_dns", target=base, port=e.port),
                            now, rules, ev)
        elif watched and d["category"] not in ALWAYS_NEW:
            self._alert("new_target", d, base, msg("alert.new_target", target=base), now, rules, ev)

    def _strict(self, d, base, now, rules, ev):
        self._alert("strict_list", d, base, msg("alert.strict_list", target=base), now, rules, ev)

    def _upload(self, d, now, val, rules):
        hour = int(now // 3600)
        rows = {r["hour"]: r["up"] for r in self.store.q(
            "SELECT hour, up FROM traffic WHERE device_id=? AND hour>?", d["id"], hour - 336)}
        cur, usual = rows.pop(hour, 0), max(rows.values(), default=0)
        if cur > val["upload_min_mb"] * 1e6 and cur > usual * val["upload_factor"]:
            self._alert("upload", d, None, msg("alert.upload", sent=cur, previous=usual), now, rules,
                        {"kind": "volume", "sent_hour": cur, "previous_max": usual})

    def _upload_new_target(self, d, now, val, rules):
        """Much data to a target the device only knows since recently: what data theft looks like. A device's usual
        uploads (camera to its cloud) hide this in the hourly total, per target it stands out."""
        day, limit = local_day(now), val["new_target_upload_mb"] * 1e6
        for r in self.store.q("SELECT host, up FROM target WHERE day=? AND device_id=? AND up>?", day, d["id"], limit):
            if r["host"].startswith("~"):
                continue
            base, key = base_domain(r["host"]), (d["id"], base_domain(r["host"]), day)
            if r["up"] < self.sent.get(key, 0) * 2:
                continue  # already reported; again only when it doubles
            b = self.store.one("SELECT first_seen FROM baseline WHERE device_id=? AND domain=?", d["id"], base)
            if not b or b["first_seen"] <= d["learn_until"] or now - b["first_seen"] > 7 * 86400:
                continue
            if len(self.sent) > 5000:
                self.sent.clear()
            self.sent[key] = r["up"]
            first = time.strftime("%Y-%m-%d %H:%M", time.localtime(b["first_seen"]))
            self._alert("upload_new_target", d, base, msg("alert.upload_new_target", sent=r["up"], target=r["host"],
                                                          first=first), now, rules,
                        {"kind": "volume", "name": r["host"], "sent_today": r["up"], "first_seen": b["first_seen"]})

    def _alert(self, rule, dev, domain, text, now, rules=None, ev=None, extra=None):
        cfg = (rules or self.settings()[0])[rule]
        if not cfg["enabled"] or dev["muted"] or self.store.one(
                "SELECT 1 FROM mute WHERE device_id=? AND rule=?", dev["id"], rule):
            return
        ev = {"time": now, **(ev or {})}
        old = self.store.one("SELECT id, state, details FROM alert WHERE rule=? AND device_id=? AND domain IS ? AND last_ts>? "
                             "ORDER BY id DESC LIMIT 1", rule, dev["id"], domain, now - 86400)
        # block expired and it continues: decide again instead of just counting
        expired = old and old["state"] == "blocked" and not self.policy.is_blocked(
            dev["id"], domain if cfg["scope"] == "target" else None)
        if old and not expired:
            det = json.loads(old["details"] or "{}")
            evs = det.setdefault("events", [])
            evs.append(ev)
            det["events"] = evs[:5] + evs[-25:] if len(evs) > 30 else evs  # keep the start and the most recent
            det.update(extra or {})
            self.store.x("UPDATE alert SET last_ts=?, count=count+1, text=?, details=? WHERE id=?", now, text,
                         json.dumps(det), old["id"])
            return
        # An incident groups: the same rule on the same device while the incident is still unhandled (otherwise e.g.
        # every new tracker domain would give its own alert), and everything that happens on the device in quick
        # succession: at most one hour pause, the incident at most two hours old.
        unrated = "AND a.incident NOT IN (SELECT id FROM incident WHERE rating<>'open') "
        prev = None if rule == "new_device" else self.store.one(
            "SELECT a.incident FROM alert a WHERE a.device_id=? AND a.rule=? AND a.state IN ('new','open') AND a.last_ts>? "
            + unrated + "ORDER BY a.last_ts DESC LIMIT 1", dev["id"], rule, now - 7 * 86400) or self.store.one(
            "SELECT a.incident FROM alert a WHERE a.device_id=? AND a.rule<>'new_device' AND a.last_ts>? "
            "AND (SELECT MIN(b.ts) FROM alert b WHERE b.incident=a.incident)>? " + unrated +
            "ORDER BY a.last_ts DESC LIMIT 1", dev["id"], now - 3600, now - 7200)
        aid = self.store.x("INSERT INTO alert(ts,last_ts,rule,level,device_id,domain,text,state,details,incident) "
                           "VALUES(?,?,?,?,?,?,?,'new',?,?)", now, now, rule, cfg["level"], dev["id"], domain, text,
                           json.dumps({"events": [ev], **(extra or {})}), prev["incident"] if prev else None)
        if not prev:
            self.store.x("UPDATE alert SET incident=id WHERE id=?", aid)
        log.info("%s: %s: %s", rule, dev["name"] or dev["hostname"] or dev["key"], domain or "")
        self.policy.on_alert(aid, cfg, dev, domain)


def event_detail(e):
    if e.remote is None:
        return {"kind": "dns", "name": e.host}
    return {"kind": "connection", "direction": "in" if e.inbound else "out", "remote": e.remote,
            "remote_port": e.port, "proto": {6: "TCP", 17: "UDP"}.get(e.proto, str(e.proto)), "name": e.host,
            "sent": e.up, "received": e.down}


def alert_view(store, aid):
    return store.one("SELECT a.*, coalesce(d.name,d.hostname,d.ip4,d.key) AS device FROM alert a "
                     "LEFT JOIN device d ON d.id=a.device_id WHERE a.id=?", aid)
