"""The DNS filter of the FRITZ!Box (FRITZ!OS 8.50 and newer) as a blocker for single domains.

CyberHomeGuard keeps a small list of the domains it blocks and offers it at its own address. The FRITZ!Box fetches the
list by itself as one of its DNS filter lists; it is set up there once by hand. Unlike AdGuard, a block counts for
every device that uses the box as DNS server, and it takes effect when the box fetches the list the next time.
"""
import re
import secrets
import time

from ..i18n import ref
from . import Module, secret

# Models with the DNS filter according to reports up to FRITZ!OS 8.50; others may get it later. Not every model with
# FRITZ!OS 8.50 has it, so for others the answer is "maybe": look whether the menu is there.
CONFIRMED = ("7690", "7630", "7590 AX", "7590", "7530 AX", "5690 Pro", "5690", "5590 Fiber", "6690", "6670")
NEEDED = (8, 50)
PLACEHOLDER = "blocked.cyberhomeguard.invalid"  # never resolves; keeps the list from being empty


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

    @property
    def token(self):
        return self.app.store.get("fritzfilter_token")

    def entries(self):
        """{domain: [device ids]}"""
        return self.app.store.get("fritzfilter", {})

    def domains(self):
        return sorted(self.entries())

    def text(self):
        """The list as the FRITZ!Box fetches it: one domain per line, subdomains included."""
        return "\n".join([PLACEHOLDER, *self.domains()]) + "\n"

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
        while not self.stopping.is_set():
            self.check_box()
            self._status()
            if self.stopping.wait(6 * 3600):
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
        return {"url": self.url(), "domains": self.domains(), "fetched": f, "box": box}

    def _status(self):
        f = self.app.store.get("fritzfilter_fetched")
        n = len(self.entries())
        self.status = ref("ff.status_fetched", n=n, when=time.strftime("%Y-%m-%d %H:%M", time.localtime(f["time"]))) \
            if f else ref("ff.status_waiting", n=n)
