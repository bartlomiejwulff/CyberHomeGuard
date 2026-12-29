"""The DNS filter of the FRITZ!Box (FRITZ!OS 8.50 and newer) as a blocker for single domains.

CyberHomeGuard keeps a small list of the domains it blocks and offers it at its own address. The FRITZ!Box fetches the
list by itself as one of its DNS filter lists; it is set up there once by hand. Unlike AdGuard, a block counts for
every device that uses the box as DNS server, and it takes effect when the box fetches the list the next time.

Two options add to it, both only in action mode like every other block: the complete list HaGeZi Pro (ads, tracking),
and the listed threats that devices in this network really contacted. Everything arrives at the box as one list.
"""
import os
import re
import secrets
import threading
import time
import urllib.request

from .. import __version__
from ..i18n import ref
from ..names import is_ip_label
from . import Module, secret

# Models with the DNS filter according to reports up to FRITZ!OS 8.50; others may get it later. Not every model with
# FRITZ!OS 8.50 has it, so for others the answer is "maybe": look whether the menu is there.
CONFIRMED = ("7690", "7630", "7590 AX", "7590", "7530 AX", "5690 Pro", "5690", "5590 Fiber", "6690", "6670")
NEEDED = (8, 50)
PLACEHOLDER = "blocked.cyberhomeguard.invalid"  # never resolves; keeps the list from being empty
PRO_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"
PRO_MIN, PRO_MAX = 1000, 50_000_000  # entries, bytes: anything outside is not the list
DOMAIN = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+")
DAY, HOUR = 86400, 3600


def parents(name):
    """The name and everything above it, without the bare top-level domain."""
    parts = name.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def fritzos(version):
    """(major, minor) from "164.08.26" or "8.50"; None if unreadable."""
    m = re.search(r"(\d+)\.(\d+)(?:-\d+)?$", (version or "").strip())
    return (int(m[1]), int(m[2])) if m else None


def support(model, version):
    """"yes", "maybe" or "no": does this box have the DNS filter?"""
    v = fritzos(version)
    if not v or v < NEEDED:
        return "no"
    name = re.sub(r"^FRITZ!Box\s*", "", model or "").strip()
    return "yes" if any(name == c or name.startswith(c + " ") for c in CONFIRMED) else "maybe"


class FritzFilter(Module):
    title = "FRITZ!Box DNS filter"
    per_device = False  # the box filters for all devices

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        st = app.store
        if not st.get("fritzfilter_token"):
            st.set("fritzfilter_token", secrets.token_urlsafe(18))
        self.box = None  # {"model", "version", "support"}
        self.pro, self.add_detected = bool(cfg.get("hagezi_pro")), bool(cfg.get("add_detected"))
        self.pro_path = os.path.join(app.data_dir, "fritzfilter", "hagezi-pro.txt")
        self.pro_error = ""
        self.build_lock, self._built = threading.Lock(), (None, b"", 0)

    @property
    def token(self):
        return self.app.store.get("fritzfilter_token")

    def entries(self):
        """{domain: [device ids]}"""
        return self.app.store.get("fritzfilter", {})

    def domains(self):
        return sorted(self.entries())

    def detected(self):
        """Listed threats that devices here contacted. Read from the alerts, so a false alarm, a rejected proposal or
        a domain that is no longer on the threat lists disappears by itself."""
        if not self.add_detected or self.app.policy.mode != "action":
            return []
        out, rejected = set(), set()
        for r in self.app.store.q("SELECT DISTINCT a.domain, a.note LIKE '%note.rejected_by_you%' AS rejected "
                                  "FROM alert a JOIN device d ON d.id=a.device_id "
                                  "WHERE a.rule IN ('threat','residential_proxy') AND a.domain IS NOT NULL AND NOT d.protected"):
            if is_ip_label(r["domain"]):
                continue
            hit = self.app.threats.host(r["domain"])
            if hit:
                (rejected if r["rejected"] else out).add(hit[1])
        return sorted(out - rejected)

    def own(self):
        return sorted({*self.domains(), *self.detected()})

    def _pro_time(self):
        try:
            return os.path.getmtime(self.pro_path)
        except OSError:
            return None

    def build(self):
        """(list as bytes, number of domains). Kept until something changes: with HaGeZi Pro it is about 5 MB."""
        own, ignore = self.own(), self.app.threats.ignore
        loaded = self._pro_time() if self.pro and self.app.policy.mode == "action" else None
        key = (tuple(own), frozenset(ignore), loaded)
        with self.build_lock:
            if self._built[0] != key:
                lines = [PLACEHOLDER, *own]  # own entries first
                if loaded:
                    # an entry also blocks all subdomains, so one above an exception would block the exception
                    above, mine = {p for i in ignore for p in parents(i)}, set(own)
                    with open(self.pro_path, encoding="utf-8") as f:
                        lines += [d for d in map(str.strip, f) if d not in mine and d not in above
                                  and not (ignore and any(p in ignore for p in parents(d)))]
                self._built = key, ("\n".join(lines) + "\n").encode(), len(lines) - 1
            return self._built[1:]

    def text(self):
        """The list as the FRITZ!Box fetches it: one domain per line, subdomains included."""
        return self.build()[0].decode()

    def load_pro(self):
        """Fetches HaGeZi Pro once a day. A broken or empty answer never replaces a good list."""
        old = self._pro_time()
        if old and time.time() - old < DAY:
            return
        tmp = self.pro_path + ".new"
        try:
            os.makedirs(os.path.dirname(self.pro_path), exist_ok=True)
            head = {"User-Agent": f"CyberHomeGuard/{__version__} (private home network)"}
            with urllib.request.urlopen(urllib.request.Request(PRO_URL, headers=head), timeout=60) as r:
                data = r.read(PRO_MAX + 1)
            if len(data) > PRO_MAX:
                raise ValueError("list is unexpectedly large")
            names = [n for n in (line.strip().lower() for line in data.decode("utf-8", "replace").splitlines())
                     if DOMAIN.fullmatch(n)]
            if old:
                with open(self.pro_path, encoding="utf-8") as f:
                    before = sum(1 for _ in f)
            else:
                before = 0
            if len(names) < max(PRO_MIN, before / 5):
                raise ValueError(f"only {len(names)} entries")
            with open(tmp, "w", encoding="utf-8") as f:
                f.write("\n".join(names) + "\n")
            os.replace(tmp, self.pro_path)
            self.pro_error = ""
            self.log.info("HaGeZi Pro loaded: %s domains", len(names))
        except (OSError, ValueError) as e:
            self.pro_error = str(e)
            self.log.warning("HaGeZi Pro not loaded, trying again in an hour: %s", e)

    def fetched(self, ip):
        self.app.store.set("fritzfilter_fetched", {"time": time.time(), "ip": ip})

    def url(self):
        w = self.app.cfg["web"]
        base = (w.get("address") or "").rstrip("/")
        if not base:
            ip = next((a for a in sorted(self.app.nets.own) if "." in a and not a.startswith("127.")), "IP")
            base = f"http://{ip}:{w['port']}"
        return f"{base}/blocklist/{self.token}.txt"

    def block_domain(self, dev, domain, on):
        entries = self.entries()
        devs = set(entries.get(domain, []))
        if on:
            devs.add(dev["id"])
        else:
            devs.discard(dev["id"])
        if devs:
            entries[domain] = sorted(devs)
        else:
            entries.pop(domain, None)
        self.app.store.set("fritzfilter", entries)
        self._status()

    def run(self):
        self.ready = True
        self._status()
        checked = None
        while not self.stopping.is_set():
            if self.pro:
                self.load_pro()
            if checked is None or time.monotonic() - checked >= 6 * HOUR:
                self.check_box()
                checked = time.monotonic()
            self._status()
            if self.stopping.wait(HOUR):
                return

    def check_box(self):
        from .fritzbox import INFO, Client
        mc = self.app.cfg["module"].get("fritzbox")
        if not mc:
            return
        try:
            info = Client(mc.get("host", "fritz.box"), mc.get("user", ""), secret(mc), mc.get("tr064_port", 49000)
                          ).call(INFO, "GetInfo")
        except Exception as e:
            self.log.info("FRITZ!Box model not readable: %s", e)
            return
        model, version = info.get("NewModelName", ""), info.get("NewSoftwareVersion", "")
        self.box = {"model": model, "version": version, "support": support(model, version)}

    def state(self):
        """Everything the web interface shows about it."""
        f = self.app.store.get("fritzfilter_fetched")
        box = dict(self.box or {})
        if f and box.get("support") != "yes":
            box["support"] = "yes"  # the box fetches the list: then it surely has the filter
        v = fritzos(box.get("version"))
        box["fritzos"] = f"{v[0]}.{v[1]:02d}" if v else ""
        data, total = self.build()
        return {"url": self.url(), "domains": self.own(), "fetched": f, "box": box, "total": total, "bytes": len(data),
                "monitor": self.app.policy.mode != "action", "add_detected": self.add_detected,
                "pro": {"loaded": self._pro_time(), "error": self.pro_error} if self.pro else None}

    def _status(self):
        f = self.app.store.get("fritzfilter_fetched")
        n = self.build()[1]
        self.status = ref("ff.status_fetched", n=n, when=time.strftime("%Y-%m-%d %H:%M", time.localtime(f["time"]))) \
            if f else ref("ff.status_waiting", n=n)
