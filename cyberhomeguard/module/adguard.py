"""AdGuard Home: reads the query log and blocks single domains, for all devices.

If the FRITZ!Box forwards DNS to AdGuard (AdGuard as upstream of the box), AdGuard only ever sees the box as client.
Such a setup is recognised from the query log: which device asked is then left to the capture."""
import base64
import collections
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from datetime import datetime

from .. import net
from ..engine import SINKHOLES
from ..i18n import ref
from ..registry import ip_raw, ip_str
from . import Module, secret

# Reasons for which AdGuard really blocked the lookup (SafeSearch and Rewrite only redirect)
BLOCKED = {"FilteredBlackList", "FilteredSafeBrowsing", "FilteredParental", "FilteredBlockedService", "FilteredInvalid"}
MARK = "! CyberHomeGuard: the following rule is managed automatically"
OLD_MARK = "! Heimwaechter: folgende Regel wird automatisch verwaltet"
FORWARDED_SHARE, FORWARDED_MIN = 0.8, 50  # share of the recent lookups that come from the router, and how many
DIRECT_SHARE = 0.5  # below this the box no longer forwards; the gap keeps a share around 80 % from switching all the time

SETTINGS_EVERY = 600  # seconds between two looks at how AdGuard answers blocked lookups


def _ts(text):
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00")).timestamp()


class AdGuard(Module):
    title = "AdGuard Home"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.url = (cfg.get("url") or "").rstrip("/")
        if not self.url.startswith(("http://", "https://")):
            raise ValueError("[module.adguard] 'url' is missing")
        self.auth = base64.b64encode(f"{cfg.get('user', '')}:{secret(cfg)}".encode()).decode()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.withdrawn, self.looked, self.sync_error = False, None, ""
        self.recent = collections.deque(maxlen=500)  # clients of the latest lookups
        self.forwarded = bool(app.store.get("adguard_forwarded"))

    def routers(self):
        """Addresses of the router: the default gateway and the FRITZ!Box from the configuration."""
        return net.router_ips(self.app.cfg) | set(self.cfg.get("router", []))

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
            self._blocking_mode()
            self._reconcile()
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
                    blocked = r.get("reason", "") in BLOCKED
                    if blocked:
                        self.app.engine.filter_said(ts, r["question"]["name"])
                    if self.forwarded and r["client"] in routers:
                        continue  # the box asks for the house; the capture sees which device asked the box
                    ips = [a["value"] for a in r.get("answer") or [] if a.get("type") in ("A", "AAAA")
                           and isinstance(a.get("value"), str)]
                    self.app.engine.on_dns(ts, r["client"], r["question"]["name"], ips,
                                           blocked=blocked,
                                           rcode=3 if r.get("status") == "NXDOMAIN" else 0)
                if done or not rows or not last or not page.get("oldest"):
                    break
                older = "&older_than=" + urllib.parse.quote(page["oldest"])
            if newest != last:
                last = newest
                self.app.store.set("adguard_cursor", last)
            self._forwarding(routers)
            self.stopping.wait(self.cfg.get("interval_s", 10))

    def _blocking_mode(self):
        """How AdGuard answers blocked lookups is up to the user. REFUSED, NXDOMAIN and 0.0.0.0 speak for themselves; an
        address of their own would look like a real contact, so it has to be known."""
        if self.looked is not None and time.monotonic() - self.looked < SETTINGS_EVERY:
            return
        self.looked = time.monotonic()
        try:
            info = self.api("dns_info") or {}
        except (OSError, ValueError) as e:
            self.log.info("blocking mode not readable: %s", e)
            return
        own = {info.get("blocking_ipv4"), info.get("blocking_ipv6")} if info.get("blocking_mode") == "custom_ip" else set()
        self.app.engine.sinkholes = SINKHOLES | {ip_str(ip_raw(i)) for i in own if i}

    def block_domain(self, dev, domain, on):
        domains = self.app.policy.domains()
        self._sync(domains | {domain} if on else domains - {domain})

    def _reconcile(self):
        """The blocks in the database count: this also brings in blocks from before the module was switched on, and
        replaces the rules per device from before 0.9.17."""
        if not self.withdrawn:
            try:
                with self.app.policy.lock:  # not while a block is being set or released
                    self._sync(self.app.policy.domains())
                self.sync_error = ""
            except (OSError, ValueError) as e:  # reading the log goes on; next try in the next round
                if str(e) != self.sync_error:
                    self.log.warning("blocks could not be written: %s", e)
                self.sync_error = str(e)

    def withdraw(self):
        self.withdrawn = True
        self._sync(set())

    def _sync(self, domains):
        """Writes the managed rules into AdGuard's own rules; the user's rules stay as they are."""
        st, new = self.app.store, {d: f"||{d}^" for d in sorted(domains)}
        # rules written into another AdGuard say nothing about this one
        saved = st.get("adguard_rules", {}) if st.get("adguard_rules_url", self.url) == self.url else {}
        if saved == new:
            return
        old, out = set(saved.values()), []
        for r in self.api("filtering/status").get("user_rules") or []:
            if r in old:
                if out and out[-1] in (MARK, OLD_MARK):
                    out.pop()
                continue
            out.append(r)
        for r in new.values():
            out += [MARK, r]
        self.api("filtering/set_rules", {"rules": out})
        st.set("adguard_rules", new)
        st.set("adguard_rules_url", self.url)

    def _forwarding(self, routers):
        if len(self.recent) < FORWARDED_MIN:
            return
        share = sum(c in routers for c in self.recent) / len(self.recent)
        forwarded = share >= (DIRECT_SHARE if self.forwarded else FORWARDED_SHARE)
        if forwarded == self.forwarded:
            return
        self.log.info("AdGuard %s", "only sees the router" if forwarded else "sees the devices again")
        self.forwarded = forwarded
        self.app.store.set("adguard_forwarded", forwarded)
        self._status()

    def _status(self):
        self.status = ref("ag.forwarded") if self.forwarded else ref("status.connected")
