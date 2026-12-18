"""Who owns an IP? Network operator and country from a local database (iptoasn.com), names via reverse lookup.

Only local lookups. The reverse lookup goes to the DNS server in the house, like any other name resolution.
"""
import bisect
import ipaddress
import socket
import threading
from array import array


class AsnDb:
    def __init__(self):
        self.v4 = (array("L"), array("L"), array("L"), array("H"))  # Anfang, Ende, ASN, Land
        self.v6 = ([], [], array("L"), array("H"))
        self.names, self.countries, self.size = {}, [], 0

    @classmethod
    def parse(cls, lines):
        """Zeilen: Anfang, Ende, ASN, Land, Beschreibung, durch Tabs getrennt."""
        db, cc = cls(), {}
        for line in lines:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5 or parts[2] == "0":
                continue
            try:
                a, b, asn = ipaddress.ip_address(parts[0]), ipaddress.ip_address(parts[1]), int(parts[2])
            except ValueError:
                continue
            t = db.v4 if a.version == 4 else db.v6
            if t[0] and int(a) < t[0][-1]:
                continue  # the file is sorted; skip outliers
            country = parts[3][:2] if parts[3] not in ("None", "") else "??"
            if country not in cc:
                cc[country] = len(db.countries)
                db.countries.append(country)
            t[0].append(int(a))
            t[1].append(int(b))
            t[2].append(asn)
            t[3].append(cc[country])
            db.names.setdefault(asn, " ".join(parts[4].split())[:80])
        db.size = len(db.v4[0]) + len(db.v6[0])
        return db

    def lookup(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        t, n = (self.v4 if a.version == 4 else self.v6), int(a)
        i = bisect.bisect_right(t[0], n) - 1
        if i < 0 or n > t[1][i]:
            return None
        asn = t[2][i]
        return {"asn": asn, "operator": self.names.get(asn, ""), "country": self.countries[t[3][i]]}


_names, _lock = {}, threading.Lock()


def reverse(ip, timeout=1.5):
    """Host name for an IP with a time limit; cached."""
    with _lock:
        if ip in _names:
            return _names[ip]
    box = []
    t = threading.Thread(target=lambda: box.append(_try(ip)), daemon=True)
    t.start()
    t.join(timeout)
    name = box[0] if box else None
    with _lock:
        if len(_names) > 5000:
            _names.clear()
        if box:
            _names[ip] = name
    return name


def _try(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None


def links(indicator):
    """Lookups on the web, only on click: the service then learns what you are looking for."""
    try:
        ipaddress.ip_address(indicator)
        ip = True
    except ValueError:
        ip = False
    from urllib.parse import quote
    q = quote(indicator, safe="")
    if ip:
        return [("AbuseIPDB", f"https://www.abuseipdb.com/check/{q}"), ("Shodan", f"https://www.shodan.io/host/{q}"),
                ("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{q}"),
                ("ThreatFox", f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{q}")]
    return [("VirusTotal", f"https://www.virustotal.com/gui/domain/{q}"),
            ("URLhaus", f"https://urlhaus.abuse.ch/browse.php?search={q}"),
            ("ThreatFox", f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{q}")]
