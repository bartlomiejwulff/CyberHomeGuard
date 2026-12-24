"""AdGuard Home: reads the query log and blocks single domains per device.

If the FRITZ!Box forwards DNS to AdGuard (AdGuard as upstream of the box), AdGuard only ever sees the box as client.
Rules per device ($client) would then never apply; such a setup is recognised from the query log, and blocks are
set for all devices instead."""
import base64
import collections
import ipaddress
import json
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from ..i18n import ref
from . import Module, secret

# Reasons for which AdGuard really blocked the lookup (SafeSearch and Rewrite only redirect)
BLOCKED = {"FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental", "FilteredBlockedService", "FilteredInvalid"}
MARK = "! CyberHomeGuard: the following rule is managed automatically"
OLD_MARK = "! Heimwaechter: folgende Regel wird automatisch verwaltet"
FORWARDED_SHARE, FORWARDED_MIN = 0.8, 50  # share of the recent lookups that come from the router, and how many


def gateways():
    """Default gateways of this computer (IPv4): normally the FRITZ!Box."""
    out = set()
    try:
        with open("/proc/net/route") as f:
            for line in f.read().splitlines()[1:]:
                p = line.split()
                if len(p) > 2 and p[1] == "00000000" and p[2] != "00000000":
                    out.add(socket.inet_ntoa(struct.pack("<I", int(p[2], 16))))
    except (OSError, ValueError):
        pass
    return out


def _ts(text):
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")).timestamp()


class AdGuard(Module):
    title = "AdGuard Home"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.url = cfg["url"].rstrip("/")
        self.auth = base64.b64encode(f"{cfg.get('user', '')}:{secret(cfg)}".encode()).decode()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.recent = collections.deque(maxlen=500)  # clients of the latest lookups
        self.forwarded = bool(app.store.get("adguard_forwarded"))

    @property
    def per_device(self):
        return not self.forwarded

    def routers(self):
        """Addresses of the router: the default gateway and the FRITZ!Box from the configuration."""
        out = gateways()
        host = (self.app.cfg["module"].get("fritzbox") or {}).get("host", "").split(":")[0]
        try:
            out.add(str(ipaddress.ip_address(host)))
        except ValueError:
            pass
        return out | set(self.cfg.get("router", []))

    def api(self, path, body=None):
        req = urllib.request.Request(f"{self.url}/control/{path}", json.dumps(body).encode() if body is not None else None,
                                     {"Authorization": "Basic " + self.auth, "Content-Type": "application/json"})
        with self.opener.open(req, timeout=15) as r:
            data = r.read()
        return json.loads(data) if data.strip().startswith((b"{", b"[")) else None

    def run(self):
        last = self.app.store.get("adguard_cursor", 0)
        self.api("status")
        self.ready, self.status = True, ref("status.connected")
        self._status()
        while not self.stopping.is_set():
            newest, older, routers = last, "", self.routers()
            for _ in range(10):  # catch up at most 5000 entries per round
                page = self.api(f"querylog?limit=500{older}")
                rows = page.get("data") or []
                done = False
                for r in rows:
                    ts = _ts(r["time"])
                    if ts <= last:
                        done = True
                        break
                    newest = max(newest, ts)
                    self.recent.append(r["client"])
                    if self.forwarded and r["client"] in routers:
                        continue  # the box asks for the house; the capture sees which device asked the box
                    ips = [a["value"] for a in r.get("answer") or [] if a.get("type") in ("A", "AAAA")
                           and isinstance(a.get("value"), str)]
                    self.app.engine.on_dns(ts, r["client"], r["question"]["name"], ips,
                                           blocked=r.get("reason", "") in BLOCKED,
                                           rcode=3 if r.get("status") == "NXDOMAIN" else 0)
                if done or not rows or not last or not page.get("oldest"):
                    break
                older = "&older_than=" + urllib.parse.quote(page["oldest"])
            if newest != last:
                last = newest
                self.app.store.set("adguard_cursor", last)
            self._forwarding(routers)
            self.stopping.wait(self.cfg.get("interval_s", 10))

    def block_domain(self, dev, domain, on):
        saved = dict(self.app.store.get("adguard_rules", {}))
        old, key = list(saved.values()), f"{dev['id']}|{domain}"
        if on:
            saved[key] = self._rule(dev["id"], domain)
        else:
            saved.pop(key, None)
        self._sync(saved, old)

    def _rule(self, dev_id, domain):
        if self.forwarded:
            return f"||{domain}^"  # AdGuard only sees the box: a rule per device would never apply
        d = self.app.store.one("SELECT ip4 FROM device WHERE id=?", dev_id) or {}
        ips = [d["ip4"]] if d.get("ip4") else []
        ips += [r["ip"] for r in self.app.store.q(
            "SELECT ip FROM addr WHERE device_id=? AND ip LIKE '%:%' AND ip NOT LIKE 'fe80%'", dev_id)]
        return f"||{domain}^$client=" + "|".join(f"'{i}'" for i in ips)

    def _sync(self, saved, old):
        """Writes the managed rules into AdGuard's own rules; the user's rules stay as they are."""
        old, out = set(old), []
        for r in self.api("filtering/status").get("user_rules") or []:
            if r in old:
                if out and out[-1] in (MARK, OLD_MARK):
                    out.pop()
                continue
            out.append(r)
        for r in dict.fromkeys(saved.values()):  # the same domain for two devices: one rule when forwarded
            out += [MARK, r]
        self.api("filtering/set_rules", {"rules": out})
        self.app.store.set("adguard_rules", saved)

    def _forwarding(self, routers):
        if len(self.recent) < FORWARDED_MIN:
            return
        share = sum(c in routers for c in self.recent) / len(self.recent)
        forwarded = share >= FORWARDED_SHARE
        if forwarded == self.forwarded:
            return
        self.log.info("AdGuard %s", "only sees the router: blocks apply to all devices" if forwarded
                      else "sees the devices again: blocks apply per device")
        self.forwarded = forwarded
        self.app.store.set("adguard_forwarded", forwarded)
        saved = self.app.store.get("adguard_rules", {})
        if saved:  # rewrite the existing blocks so that they apply
            self._sync({k: self._rule(int(k.split("|", 1)[0]), k.split("|", 1)[1]) for k in saved}, saved.values())
        self._status()

    def _status(self):
        self.status = ref("ag.forwarded") if self.forwarded else ref("status.connected")
