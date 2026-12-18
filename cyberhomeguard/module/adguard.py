"""AdGuard Home: reads the query log and blocks single domains per device."""
import base64
import json
import re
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


def _ts(text):
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")).timestamp()


class AdGuard(Module):
    title = "AdGuard Home"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.url = cfg["url"].rstrip("/")
        self.auth = base64.b64encode(f"{cfg.get('user', '')}:{secret(cfg)}".encode()).decode()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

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
        while not self.stopping.is_set():
            newest, older = last, ""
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
            self.stopping.wait(self.cfg.get("interval_s", 10))

    def block_domain(self, dev, domain, on):
        saved = self.app.store.get("adguard_rules", {})
        key = f"{dev['id']}|{domain}"
        rules = self.api("filtering/status").get("user_rules") or []
        if on:
            ips = [dev["ip4"]] + [r["ip"] for r in self.app.store.q(
                "SELECT ip FROM addr WHERE device_id=? AND ip LIKE '%:%' AND ip NOT LIKE 'fe80%'", dev["id"])]
            rule = f"||{domain}^$client=" + "|".join(f"'{i}'" for i in ips)
            rules += [MARK, rule]
            saved[key] = rule
        else:
            rule = saved.pop(key, None)
            if rule in rules:
                i = rules.index(rule)
                del rules[i - 1 if i and rules[i - 1] in (MARK, OLD_MARK) else i:i + 1]
        self.api("filtering/set_rules", {"rules": rules})
        self.app.store.set("adguard_rules", saved)
