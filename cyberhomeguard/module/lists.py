"""Loads threat lists once a day and afterwards also checks the targets already stored."""
import json
import os
import time
import urllib.request

from .. import __version__
from ..threats import parse
from ..i18n import ref
from . import Module, secret

HAGEZI = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/"
SOURCES = [
    ("hagezi-domains", "HaGeZi TIF", "domains", HAGEZI + "wildcard/tif-onlydomains.txt"),
    ("hagezi-ips", "HaGeZi TIF IPs", "ips", HAGEZI + "ips/tif.txt"),
    ("spamhaus-v4", "Spamhaus DROP", "nets", "https://www.spamhaus.org/drop/drop_v4.json"),
    ("spamhaus-v6", "Spamhaus DROP", "nets", "https://www.spamhaus.org/drop/drop_v6.json"),
]
ASN = ("ip2asn", "IPtoASN", "asn", "https://iptoasn.com/data/ip2asn-combined.tsv.gz")
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
DAY = 86400


class Lists(Module):
    title = "Threat lists"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.dir = os.path.join(app.data_dir, "threats")
        self.sources = [tuple(s) for s in cfg.get("sources", SOURCES)] + ([ASN] if cfg.get("asn", True) else [])
        self.key = secret(cfg, "threatfox_key")
        self.errors = {}

    def path(self, key):
        return os.path.join(self.dir, key + ".txt")

    def run(self):
        os.makedirs(self.dir, exist_ok=True)
        jobs = list(self.sources) + ([("threatfox", "ThreatFox", "threatfox", THREATFOX)] if self.key else [])
        for job in jobs:
            if os.path.exists(self.path(job[0])):
                self._load(*job[:3])
        self._status()
        while not self.stopping.is_set():
            changed = False
            for key, title, kind, url in jobs:
                # Spamhaus asks for at most one download a day; after an error only again in an hour
                age = time.time() - os.path.getmtime(self.path(key)) if os.path.exists(self.path(key)) else DAY * 99
                if age > DAY and not self.stopping.is_set():
                    changed |= self._fetch(key, title, kind, url)
            self._status()
            if changed or not self.app.store.get("look_back_day"):
                self.look_back()
            self.stopping.wait(3600)

    def _open(self, kind, url):
        head = {"User-Agent": f"CyberHomeGuard/{__version__} (private home network)"}
        if kind != "threatfox":
            return urllib.request.urlopen(urllib.request.Request(url, headers=head), timeout=60)
        body = json.dumps({"query": "get_iocs", "days": 7}).encode()
        return urllib.request.urlopen(urllib.request.Request(url, body, {**head, "Auth-Key": self.key}), timeout=60)

    def _fetch(self, key, title, kind, url):
        tmp, size = self.path(key) + ".new", 0
        try:
            with self._open(kind, url) as r, open(tmp, "wb") as f:
                if kind == "threatfox":
                    f.write(threatfox_lines(json.loads(r.read(80_000_000))).encode())
                else:
                    if url.endswith(".gz"):
                        import gzip
                        r = gzip.GzipFile(fileobj=r)
                    while chunk := r.read(1 << 16):
                        size += len(chunk)
                        if size > 80_000_000:
                            raise ValueError("list is unexpectedly large")
                        f.write(chunk)
            if kind == "asn":
                return self._asn(tmp)
            old, new = self.app.threats.sources.get(key), self._parse(tmp, key, title, kind)
            # a broken or empty answer must not replace a good list
            if not len(new) and kind != "threatfox" or old and len(new) < len(old) / 5 and len(old) > 100:
                raise ValueError(f"only {len(new)} entries, keeping the old list")
            os.replace(tmp, self.path(key))
            self.app.threats.replace(new)
            self.errors.pop(key, None)
            self.log.info("%s loaded: %s entries", key, len(new))
            return True
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.errors[key] = str(e)
            self.log.warning("%s not loaded: %s", key, e)
            return False

    @staticmethod
    def _parse(path, key, title, kind):
        with open(path, encoding="utf-8", errors="replace") as f:
            return parse(key, title, kind, f)

    def _asn(self, tmp=None):
        from ..ipinfo import AsnDb
        path = tmp or self.path("ip2asn")
        with open(path, encoding="utf-8", errors="replace") as f:
            db = AsnDb.parse(f)
        if db.size < 1000 and tmp:
            raise ValueError(f"only {db.size} entries, keeping the old database")
        if tmp:
            os.replace(tmp, self.path("ip2asn"))
        self.app.asn = db
        self.errors.pop("ip2asn", None)
        return False

    def _load(self, key, title, kind):
        if kind == "asn":
            return self._asn()
        self.app.threats.replace(self._parse(self.path(key), key, title, kind))

    def _status(self):
        src = self.app.threats.sources
        files = [os.path.getmtime(self.path(k)) for k in src if os.path.exists(self.path(k))]
        asn = getattr(self.app, "asn", None)
        self.ready = bool(src)
        self.status = ref("lists.status", domains=sum(len(s.domains) for s in src.values()),
                          ips=sum(len(s.ips) + len(s.ports) for s in src.values()),
                          nets=sum(len(s.nets[0]) for s in src.values()),
                          oldest=ref("lists.oldest", time=time.strftime("%Y-%m-%d %H:%M", time.localtime(min(files))))
                          if files else "",
                          asn=ref("lists.asn", n=asn.size) if asn else "",
                          errors=ref("lists.errors", list=", ".join(f"{k} ({e})" for k, e in self.errors.items()))
                          if self.errors else "",
                          sources="HaGeZi, © The Spamhaus Project, iptoasn.com" + (", abuse.ch ThreatFox" if self.key else ""))

    def look_back(self):
        """Holds new lists against the past: has anyone been there already?"""
        from ..store import day_start
        found = 0
        for r in self.app.store.q("SELECT device_id, host, max(day) day, sum(blocked) blocked, sum(conns) conns "
                                  "FROM target GROUP BY device_id, host"):
            hit = self.app.threats.host(r["host"])
            if hit:
                found += self.app.rules.past_threat(r["device_id"], r["host"], hit, day_start(r["day"]),
                                                    not r["conns"])  # only lookups: no contact seen
        self.app.store.set("look_back_day", int(time.time()))
        if found:
            self.log.info("look back: %s hits in stored targets", found)


def threatfox_lines(data):
    if data.get("query_status") not in ("ok", "no_result"):
        raise ValueError(f"ThreatFox answers: {data.get('query_status')}")
    rows = data.get("data") or []
    out = []
    for r in rows if isinstance(rows, list) else []:
        if int(r.get("confidence_level") or 0) < 75 or r.get("ioc_type") not in ("domain", "ip:port"):
            continue
        ioc = str(r["ioc"]).strip().lower()
        malware = " ".join(str(r.get("malware_printable") or "malware").split())[:40]
        out.append(f"{'domain' if r['ioc_type'] == 'domain' else 'ip'}\t{ioc}\t{malware}")
    return "\n".join(out) + "\n"
