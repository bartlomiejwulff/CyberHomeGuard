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

# Servers that devices only talk to when they take part in a residential proxy network: SDKs hidden in apps and boxes, and
# apps that sell or share the connection. Websites of the providers are left out on purpose, visiting one is harmless.
# Sources: Google Threat Intelligence on IPIDEA (January 2026), github.com/Flo5k5/proxyware-blocklist (MIT),
# arxiv.org/abs/2612.07426. Can be extended in the configuration.
PROXY_HOSTS = {
    # IPIDEA: Packet, Castar, Hex and Earn SDK
    "packetsdk.io", "packetsdk.net", "packetsdk.xyz", "castarsdk.com", "hexsdk.com", "earnsdk.io", "holadns.com",
    "martianinc.co", "okamiboss.com", "willmam.com", "v46wd6uramzkmeeo.in", "6b86b273ff34fce1.online",
    "0aa0cf0637d66c0d.com", "aa86a52a98162b7d.com", "442fe7151fb1e9b5.com", "bdrv7wlbszfotkqf.uk",
    "8f00b204e9800998.com", "a7b37115ce3cc2eb.com", "00857cca77b615c369f48ead5f8eb7f3.com",
    "31d58c226fc5a0aa976e13ca9ecebcc8.com", "8b21a945159f23b740c836eb50953818.com",
    "cfe47df26c8eaf0a7c136b50c703e173.com", "af4760df2c08896a9638e26e7dd20aae.com",
    "a8d3b9e1f5c7024d6e0b7a2c9f1d83e5.com", "b5e9a2d7f4c8e3b1a0d6f2e9c5b8a7d.com",
    "e4f8c1b9a2d7e3f6c0b5a8d9e2f1c4d.com", "3k7m1n9p4q2r6s8t0v5w2x4y6z8u9.com", "7x2k9n4p1q0r5s8t3v6w0y2z4u7b9.com",
    # Bright Data (formerly Luminati), EarnApp, Hola
    "brdtnet.com", "brd-cdn.com", "bright-sdk.com", "lum-sdk.io", "clientsdk.luminatinet.com",
    "clientsdk.luminati-china.io", "client.earnapp.com", "perr.h-cdn.com", "perr.l-agent.me", "perr.l-err.biz",
    "client.hola.org", "client.holax.io", "client.hola-vpn.com", "client.holabrowser.com", "client.holafreevpn.com",
    "client.holavpn.net", "client.holavpnandroid.com", "client.holavpnextension.com", "client.holavpninstaller.com",
    "client.holavpnrussia.com", "client.holavpnworld.com",
    # Honeygain, Massive, Peer2Profit, EarnFM, Grass, ProxyRack, NetNut
    "api.honeygain.com", "reporting.honeygain.com", "geo-network.joinmassive.com", "network.joinmassive.com",
    "api.peer2profit.global", "check.peer2profit.site", "updates.peer2profit.app", "api.earn.fm", "director.grass.io",
    "peer.proxyrack.com", "ss.netnut.io",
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
