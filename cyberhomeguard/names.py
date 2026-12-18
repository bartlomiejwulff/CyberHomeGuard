"""Classifying domain names: base domain, folding random names, well-known services."""
import re
from functools import lru_cache

# Short version of the Public Suffix List; good enough for "does this belong to the same provider?"
_SLD = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gv"}
_HOSTING = {"github.io", "cloudfront.net", "azurewebsites.net", "herokuapp.com",
            "web.app", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "duckdns.org"}


@lru_cache(20000)
def base_domain(host):
    if is_ip_label(host) or " " in host:
        return host
    p = host.split(".")
    if len(p) <= 2:
        return host
    if len(p) >= 3 and ".".join(p[-2:]) in _HOSTING:
        return ".".join(p[-3:])
    if len(p[-1]) == 2 and p[-2] in _SLD:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def is_ip_label(host):
    return ":" in host or host.replace(".", "").isdigit()


@lru_cache(20000)
def normalize(host):
    """r3---sn-4g5e6nsz.googlevideo.com -> *.googlevideo.com, so the database does not overflow."""
    if is_ip_label(host):
        return host
    base = base_domain(host)
    sub = host[:-len(base)].rstrip(".")
    if not sub:
        return host
    out = []
    for label in sub.split("."):
        noisy = len(label) > 24 or len(re.findall(r"\d", label)) >= 4
        if not (noisy and out and out[-1] == "*"):
            out.append("*" if noisy else label)
    return ".".join(out[-3:]) + "." + base


def matches(host, domains):
    """True if host itself or one of its parent domains is in the set."""
    while host:
        if host in domains:
            return True
        _, _, host = host.partition(".")
    return False


# Public DNS services. Talking to them directly bypasses the DNS server of the house.
DOH_HOSTS = {
    "dns.google", "dns.google.com", "cloudflare-dns.com", "one.one.one.one", "mozilla.cloudflare-dns.com",
    "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com",
    "dns.adguard-dns.com", "dns.adguard.com", "dns.nextdns.io", "doh.cleanbrowsing.org",
    "dns.controld.com", "freedns.controld.com", "dns.mullvad.net", "doh.dns.sb", "dns0.eu",
}
RESOLVER_IPS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
    "208.67.220.220", "94.140.14.14", "94.140.15.15", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
}

# Automatic content recognition (ACR) and usage measurement on TVs. Can be extended in the configuration.
TRACKERS = {
    "samsungacr.com", "acr-eu-prd.samsungcloud.tv", "acr-us-prd.samsungcloud.tv", "samsungads.com",
    "alphonso.tv", "lgads.tv", "lgsmartad.com", "tvinteractive.tv", "cognitivenetworks.com",
    "samba.tv", "flingo.tv", "acr0.samsungcloudsolution.com", "ads.roku.com",
    "logs.roku.com", "app-measurement.com", "scorecardresearch.com", "ioam.de", "adjust.com",
    "appsflyer.com", "ad.lgappstv.com", "info.lgsmartad.com",
}

# Device categories; their names are in the translations (category.<key>)
CATEGORIES = ("tv", "iot", "camera", "computer", "phone", "server", "network", "unknown")

_GUESS = [
    ("tv", r"\btv\b|tv[-_]|[-_]tv|bravia|webos|fire-?tv|chromecast|roku|appletv|shield"),
    ("camera", r"cam\b|camera|kamera|reolink|ipc[-_]|doorbell|klingel"),
    ("phone", r"iphone|ipad|android|galaxy|pixel|handy|phone"),
    ("iot", r"esp[-_0-9]|tuya|shelly|tasmota|echo|alexa|hue|wlan-?\d|sensor|plug|wled|growatt|noah|robot|vacuum"),
    ("server", r"proxmox|\bpve|synology|nas\b|diskstation|homeassistant|server|debian|ubuntu"),
    ("network", r"fritz|repeater|switch|access-?point|unifi|powerline"),
    ("computer", r"desktop|laptop|notebook|macbook|imac|thinkpad|\bpc\b|-pc"),
]


def guess_category(name):
    for category, pat in _GUESS:
        if re.search(pat, name or "", re.I):
            return category
    return "unknown"
