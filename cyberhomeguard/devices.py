"""What kind of device is it? Three clues, the most reliable one first:

name     what the user or the router calls it ("Fernseher", "Shelly-Plug", "iPhone-von-Anna")
vendor   first half of the MAC address, for vendors that only make one kind of device
traffic  services only such a device talks to (update server of a TV, cloud of a camera)

A wrong "phone" or "computer" would end the behaviour alerts for a device, a wrong "iot" may turn content analysis on.
So in doubt it stays "unknown", which is watched; and traffic, which a device controls itself, never leads to a
category that is watched less.
"""
import json
import os
import re
from functools import lru_cache

from .names import base_domain, is_ip_label, matches

# "<" and ">" stand for "no letter before/after": "hue" must not find Huey, "nas" must not find Jonas-PC
_NAMES = [
    ("unknown", r"nintendo|playstation|<ps[345]>|xbox"),  # game consoles have no category of their own
    ("camera", r"(?<!s)cam>|camera|kamera>|kameras>|reolink|<ipc[-_]|doorbell|klingel|doorbird|<instar>|hikvision|dahua|<ds-2cd|foscam|ezviz"
               r"|<arlo>|blink-|baby-?(phone|fon|monitor)|<tapo[-_ ]?[ct]\d|<c\d{3}[-_ ]tapo|eufy-?cam|homebase"),
    ("iot", r"wled|<esp[-_0-9]|<esp(32|8266)|tuya|shelly|tasmota|<echo|alexa|<hue(bridge)?>|wlan-?\d|sensor|robot|vacuum|growatt|plug>"
            r"|roborock|saug(er|rob)|soundbar|klimaanlage|luftreiniger|purifier|wetterstation|kaffee|mystrom|roomba|ecovacs|deebot|dreame|landroid|<worx>|gardena|maeher|<sonos|homepod|google-home|<nest>|nest-|tado>"
            r"|netatmo|geschirrsp|spuelmaschine|waschm|trockner>|kuehlschrank|backofen|thermomix|thermostat|heizung|vaillant"
            r"|viessmann|buderus|waermepumpe|wechselrichter|fronius|solaredge|dtu>|<opendtu|hoymiles|solix|zendure|wallbox|e-?charger"
            r"|homewizard|tibber|<nuki|homematic|<ccu[23]>|raspberrymatic|<gira>|loxone|dyson|withings|epson|laserjet|officejet"
            r"|deskjet|<hp[0-9a-f]{6}>|<canon|<br[wn][0-9a-f]{6,}|<brother>|drucker|printer|kindle|toniebox|<lifx|nanoleaf|yeelight"
            r"|meross|govee|<wiz[-_]|<tapo>|<[ph]\d{3}>|<kasa|dirigera|tradfri|rauchmelder|aqara|switch-?bot|smart-?(switch|home|plug)"
            r"|sonoff|lichtschalter|steckdose|<lampe|rolll?aden|<bosch-|<siemens|<miele"),
    ("server", r"proxmox|<pve|synology|<(home-?|mein-?|my-?|media-?|backup-?)?nas>|diskstation|<ds\d{3}|home-?assistant|server|debian|ubuntu|docker|qnap"
               r"|truenas|unraid|raspberry|<pi-?hole|adguard|<plex|jellyfin|iobroker|openhab|mycloud|terramaster|<omv>"
               r"|openmediavault|cyberhomeguard|nextcloud"),
    ("tv", r"(samsung|webos|magenta|apple|fire|google|android|smart|philips|lg|<mi)-?tv|<tv>|bravia|webos|chromecast|roku"
           r"|<shield>|fernseher|telewizor|tizen|<[qu]e\d\d[a-z]|hisense|viera|<sky-?q|<vu-?(duo|uno|solo|zero|ultimo)|dreambox"
           r"|beamer|mi-?box|<tcl-|<waipu|<loewe>|<kodi>|media-?receiver|<aft(mm|ss?|t|r|b|n|ka|kry|km|krt|ga)>"),
    ("phone", r"iphone|ipad|android|galaxy|<pixel|handy>|handys>|phone|<xiaomi-\d|redmi|oneplus|<huawei-p|<honor-|<sm-[a-z]\d{3}"
              r"|<poco>|<realme|<nokia-[gx]|<mi-\d\d>|<moto-|tablet|<oppo-|telefon|smartfon|s-[as]\d\d(-ultra|-plus|-fe)?>|<[as]\d\ds?(-ultra|-plus|-fe)?-(von|from)-"),
    ("network", r"fritz|repeater|<switch>|-switch|access-?point|unifi|powerline|devolo|<us[wg]-|<u[67]-(lite|pro|lr|mesh)"
                r"|<gs\d{3}e?|speedport|openwrt|<ap-|<eap\d{3}|<deco-|mikrotik|opnsense|pfsense|<eero|<orbi>"),
    ("computer", r"desktop|laptop|notebook|macbook|imac>|mac-?(mini|studio|pro)|(?<!philip)s-(mbp|mba|air)>|thinkpad|<pc>|surface|<win-"
                 r"|steam-?deck|chromebook|<dell>|elitebook|ideapad|<aspire>|rechner"),
    ("iot", r"<noah>"),  # solar storage, but also a first name: only if nothing else fits
]
_NAMES = [(c, re.compile(p.replace("(?<", "\0").replace("<", "(?<![a-z])").replace(">", "(?![a-z])").replace("\0", "(?<")))
          for c, p in _NAMES]
_PLACEHOLDER = re.compile(r"pc(-\d{1,3}){4}|pc(-[0-9a-f]{2}){6}")  # the FRITZ!Box calls devices without a name like that
_UMLAUTS = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss", " ": "-", "_": "-", "!": "-", ".": "-"})

# Only vendors whose devices in a home are of one kind. Everything else in vendors.json is only shown.
_VENDORS = {
    "iot": ("Espressif", "Tuya", "Shelly", "Sonos", "Philips Hue", "iRobot", "Roborock", "Dreame", "Miele",
            "BSH (Bosch/Siemens)", "Vaillant", "Viessmann", "Netatmo", "tado", "Nuki", "Loxone", "eQ-3 (Homematic)",
            "Dyson", "Withings", "Epson", "Canon", "Brother", "SMA", "Fronius", "SolarEdge", "Growatt", "Enphase",
            "HomeWizard", "Nanoleaf", "Yeelight", "Meross", "WiZ", "IKEA", "Aqara", "tonies", "Denon/Marantz", "go-e",
            "KEBA", "Nest"),
    "camera": ("Hikvision", "Dahua", "Reolink", "EZVIZ", "Arlo", "Ring", "Blink", "Wyze", "Amcrest", "Uniview",
               "DoorBird", "Axis"),
    "tv": ("Roku", "Hisense", "TCL", "TP Vision (Philips TV)", "Vestel"),
    "server": ("Synology", "QNAP", "ASUSTOR", "Proxmox"),
    "network": ("AVM (FRITZ!)", "devolo", "MikroTik"),
}
_VENDORS = {v: c for c, names in _VENDORS.items() for v in names}
_MOSTLY = {"Amazon": "iot"}  # mostly Echo, but also Fire TV: what it talks to counts first
_CONSOLES = {"Nintendo", "Sony PlayStation"}  # "Switch" is a console here, not a network switch

# Services that a device of this kind contacts by itself. Apps on phones use some of them too, hence FEW.
_SERVICES = {
    "tv": {"samsungcloudsolution.com", "samsungcloudsolution.net", "samsungcloud.tv", "samsungacr.com", "samsungqbe.com",
           "lgtvsdp.com", "lgtvcommon.com", "lgtviot.com", "nextlgsdp.com", "lgsmartad.com", "lgappstv.com",
           "nettvservices.com", "roku.com", "firetvcaptiveportal.com"},
    "camera": {"reolink.com", "hik-connect.com", "ezvizlife.com", "easy4ipcloud.com", "immedia-semi.com", "arloxcld.com"},
    "iot": {"tuyaeu.com", "tuyaus.com", "tuyacn.com", "shelly.cloud", "roborock.com", "ecovacs.com", "meethue.com",
            "netatmo.net", "tado.com", "home-connect.com", "coolkit.cc", "io.mi.com", "meross.com", "growatt.com",
            "hoymiles.com", "solaredge.com"},
}
# A single-purpose device knows few providers. A phone with the app of the TV or the camera knows many.
FEW = {"tv": 60, "camera": 15, "iot": 15}


def by_name(name):
    """Category according to the name, None if it says nothing. "unknown" = known, but fits no category."""
    name = (name or "").lower().translate(_UMLAUTS)
    if _PLACEHOLDER.fullmatch(name):
        return None
    return next((c for c, pattern in _NAMES if pattern.search(name)), None)


@lru_cache(1)
def _prefixes():
    with open(os.path.join(os.path.dirname(__file__), "vendors.json"), encoding="utf-8") as f:
        return {p: vendor for vendor, prefixes in json.load(f).items() for p in prefixes.split()}


def private_mac(mac):
    """Made up by the device instead of assigned by the vendor, as phones do it for privacy."""
    return bool(mac) and bool(int(mac[:2], 16) & 2)


def vendor(mac):
    """Vendor according to the MAC address; None for private addresses and vendors not in the list."""
    if not mac or private_mac(mac):
        return None
    digits = mac.replace(":", "").lower()
    return next((_prefixes()[digits[:n]] for n in (9, 7, 6) if digits[:n] in _prefixes()), None)


def by_traffic(hosts, current=None):
    """hosts: {host: number of days contacted}. current: category found this way before; it needs less to stay."""
    hosts = {h: n for h, n in hosts.items() if "." in h and not is_ip_label(h) and not h.startswith("~")}
    providers = len({base_domain(h) for h in hosts})
    if current in FEW and providers <= 2 * FEW[current]:
        return current
    found = {c for c, services in _SERVICES.items() for h, n in hosts.items() if n >= 2 and matches(h, services)}
    if any(n >= 2 and "hbbtv" in h for h, n in hosts.items()):  # red button of German TV channels
        found.add("tv")
    if "tv" in found:
        found.discard("iot")  # TVs also control lamps
    return found.pop() if len(found) == 1 and providers <= FEW[min(found)] else None


def classify(names, mac, hosts=dict, current=None):
    """(category, clue). hosts is a function, because the traffic is only needed if name and vendor say nothing."""
    maker = vendor(mac)
    if maker in _CONSOLES:
        return "unknown", None
    for name in names:
        category = by_name(name)
        if category:
            return category, "name" if category != "unknown" else None
    if maker in _VENDORS:
        return _VENDORS[maker], "vendor"
    category = None if private_mac(mac) else by_traffic(hosts(), current)
    if category:
        return category, "traffic"
    return (_MOSTLY[maker], "vendor") if maker in _MOSTLY else ("unknown", None)
