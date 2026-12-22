"""Simulated network traffic as real packets, for the demo and tests."""
import random
import socket
import struct
import time

from .i18n import ref
from .module import Module

ROUTER = b"\x02\x00\x00\x00\x00\x01"


def ip(a):
    return socket.inet_pton(socket.AF_INET6 if ":" in a else socket.AF_INET, a)


def eth(smac, dmac, src, dst, proto, body, ttl=64):
    if ":" in src:
        head, et = struct.pack(">IHBB", 6 << 28, len(body), proto, ttl) + ip(src) + ip(dst), b"\x86\xdd"
    else:
        head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, ttl, proto, 0) + ip(src) + ip(dst)
        et = b"\x08\x00"
    return dmac + smac + et + head + body


def udp(smac, dmac, src, sport, dst, dport, data=b""):
    return eth(smac, dmac, src, dst, 17, struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data)


def tcp(smac, dmac, src, sport, dst, dport, data=b"", flags=0x18, seq=1, ttl=None):
    if ttl is None:
        ttl = 64 if src.startswith(("192.168.", "10.", "fd")) else 52  # from the internet: some hops away
    return eth(smac, dmac, src, dst, 6, struct.pack(">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, 1, 0x50, flags, 9999, 0, 0) + data,
               ttl)


def qname(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def dns_query(name, qid=7, qtype=1):
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack(">HH", qtype, 1)


def dns_reply(name, ips, qid=7):
    out = struct.pack(">HHHHHH", qid, 0x8180, 1, len(ips), 0, 0) + qname(name) + struct.pack(">HH", 1, 1)
    for a in ips:
        raw = ip(a)
        out += struct.pack(">HHHIH", 0xC00C, 28 if len(raw) == 16 else 1, 1, 300, len(raw)) + raw
    return out


def client_hello(name, pad=0):
    sni = struct.pack(">HBH", len(name) + 3, 0, len(name)) + name.encode()
    ext = b""
    if pad:
        ext += struct.pack(">HH", 51, pad) + b"k" * pad
    ext += struct.pack(">HH", 0, len(sni)) + sni + struct.pack(">HH", 43, 3) + b"\x02\x03\x04"
    body = b"\x03\x03" + b"r" * 32 + b"\x20" + b"s" * 32 + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def pcap(packets, linktype=1, modified=False):
    out = [struct.pack("<IHHiIII", 0xA1B2CD34 if modified else 0xA1B2C3D4, 2, 4, 0, 0, 1600, linktype)]
    for ts, data in packets:
        out.append(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(data), len(data)) + (b"\0" * 8 if modified else b"") + data)
    return b"".join(out)


class World:
    """A small household. Every domain gets a fixed made-up IP."""
    DEVICES = [  # name, last IP byte, [(domain, MB down, MB up, share of hours)]
        ("Samsung-TV", 60, [("occ-0-2773-64.1.nflxso.net", 900, 9, .25), ("api-global.netflix.com", 3, 1, .3),
                            ("acr-eu-prd.samsungcloud.tv", .4, 14, .35), ("osb-apps.samsungqbe.com", 2, .6, .5)]),
        ("Laptop", 21, [("github.com", 40, 12, .4), ("r3---sn-4g5e6nsz.googlevideo.com", 600, 6, .3),
                              ("outlook.office365.com", 25, 18, .5), ("deb.debian.org", 60, .5, .1)]),
        ("iPhone", 24, [("gateway.icloud.com", 30, 45, .6), ("web.whatsapp.net", 12, 9, .7), ("api.spotify.com", 70, 1, .3)]),
        ("ESP-Tuya-Sensor", 71, [("a1.tuyaeu.com", .05, .08, 1)]),
        ("Echo-Show", 72, [("avs-alexa-eu.amazon.com", 4, 2, .8), ("device-metrics-us.amazon.com", .1, .9, .6)]),
        ("Synology-NAS", 10, [("backup.example.net", 4, 350, .05), ("update.synology.com", 2, .1, .1)]),
        ("Yard-Camera", 73, [("p2p.reolink.com", .3, 1.2, .9)]),
        ("Homeassistant", 11, [("version.home-assistant.io", .4, .1, .4), ("api.open-meteo.com", .6, .1, .9)]),
    ]

    def __init__(self, engine, seed=4):
        self.e, self.r, self.ports = engine, random.Random(seed), 40000

    def addr(self, name):
        r = random.Random(name)
        return f"{r.choice([23, 52, 93, 104, 151, 185])}.{r.randrange(1, 250)}.{r.randrange(1, 250)}.{r.randrange(1, 250)}"

    def talk(self, ts, last, name, down, up, ask=True, target=None, port=443):
        mac, me, dst = bytes([2, 0, 0, 0, 1, last]), f"192.168.178.{last}", target or self.addr(name)
        self.ports = 40000 + (self.ports + 1) % 20000
        p = lambda data, size=None: self.e.packet(ts, data, int(size or len(data)), 1)
        if ask:
            p(udp(mac, ROUTER, me, self.ports, "192.168.178.1", 53, dns_query(name)))
            p(udp(ROUTER, mac, "192.168.178.1", 53, me, self.ports, dns_reply(name, [dst])))
        p(tcp(mac, ROUTER, me, self.ports, dst, port, flags=2, seq=0), 60)
        if port == 443 and ask:
            hello = client_hello(name, 1250)
            p(tcp(mac, ROUTER, me, self.ports, dst, port, hello[:1400]))
            p(tcp(mac, ROUTER, me, self.ports, dst, port, hello[1400:], seq=1401))
        p(tcp(mac, ROUTER, me, self.ports, dst, port), up * 1e6)
        p(tcp(ROUTER, mac, dst, port, me, self.ports), down * 1e6)

    def plain(self, ts, last, name, port, sent, answer=b"", target=None, size=1400):
        """Connection with real content, spread over packets."""
        mac, me, dst = bytes([2, 0, 0, 0, 1, last]), f"192.168.178.{last}", target or self.addr(name)
        self.ports = 40000 + (self.ports + 1) % 20000
        e, sp = self.e, self.ports
        out = lambda d, fl=0x18, seq=1: e.packet(ts, tcp(mac, ROUTER, me, sp, dst, port, d, fl, seq), 60 + len(d), 1)
        back = lambda d, fl=0x18, seq=1: e.packet(ts, tcp(ROUTER, mac, dst, port, me, sp, d, fl, seq), 60 + len(d), 1)
        if name:
            e.packet(ts, udp(ROUTER, mac, "192.168.178.1", 53, me, sp, dns_reply(name, [dst])), 90, 1)
        out(b"", 2, 0)
        back(b"", 0x12, 0)
        for i in range(0, len(sent), size):
            out(sent[i:i + size], seq=1 + i)
        for i in range(0, len(answer), size):
            back(answer[i:i + size], seq=1 + i)

    def hour(self, ts, scale=1.0):
        h = time.localtime(ts).tm_hour
        day = .12 if h < 6 else .5 if h < 15 else 1.4 if h < 23 else .6
        for name, last, talks in self.DEVICES:
            always = name.startswith(("ESP", "Yard", "Home", "Echo", "Synology"))
            for dom, down, up, share in talks:
                if self.r.random() < share * (1 if always else day):
                    f = self.r.uniform(.4, 1.7) * scale
                    self.talk(ts, last, dom, down * f, up * f)

    def incidents(self, ts):
        self.talk(ts, 73, "", .1, 130, ask=False, target="47.91.20.14", port=8443)  # camera uploads to a fixed IP
        self.talk(ts, 72, "dns.google", .2, .1, target="8.8.8.8")  # Echo bypasses DNS
        self.talk(ts, 60, "ads.samba.tv", .1, .3)
        self.talk(ts, 71, "log.unknown-service.cn", .1, .4)
        self.talk(ts, 73, "c2.demo-botnet.example", .1, .1)
        self.plain(ts, 73, "api.cheapcam.example", 80, b"GET /login.cgi?user=admin&pwd=secret123&mac=020000000149 HTTP/1.1\r\n"
                   b"Host: api.cheapcam.example\r\nUser-Agent: CamSDK/2.1 (fw 4.0.7)\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n")
        self.plain(ts, 73, "api.cheapcam.example", 443, b"\x7f\x03" + bytes(range(40, 240)))
        for i in range(12):  # the TV keeps asking for blocked domains, AdGuard answers 0.0.0.0
            self.e.on_dns(ts + 30 * i, "192.168.178.60", ("telemetry.demo-botnet.example", "c2.demo-botnet.example")[i % 2],
                          ["0.0.0.0"])
        cam, me = bytes([2, 0, 0, 0, 1, 73]), "192.168.178.73"
        for i in range(42):  # the camera looks for further victims via Telnet, almost nobody answers
            self.e.packet(ts + 5 * i, tcp(cam, ROUTER, me, 45000 + i, f"103.{20 + i}.{i * 7 % 250}.{i * 13 % 250 + 1}", 23,
                                          b"", 2, 0), 60, 1)
        for i, ip in enumerate(("45.148.10.122", "45.148.10.122", "77.90.185.243")):  # access from outside to the NAS
            self.inbound(ts + 120 * i, 10, ip, 5001, b"GET /webman/login.cgi HTTP/1.1\r\nHost: nas\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n")

    def inbound(self, ts, last, src, port, sent, answer):
        mac, me, e = bytes([2, 0, 0, 0, 1, last]), f"192.168.178.{last}", self.e
        self.ports = 40000 + (self.ports + 1) % 20000
        sp = self.ports
        e.packet(ts, tcp(ROUTER, mac, src, sp, me, port, b"", 2, 0), 60, 1)
        e.packet(ts, tcp(mac, ROUTER, me, port, src, sp, b"", 0x12, 0), 60, 1)
        e.packet(ts, tcp(ROUTER, mac, src, sp, me, port, sent), 60 + len(sent), 1)
        e.packet(ts, tcp(mac, ROUTER, me, port, src, sp, answer), 60 + len(answer), 1)


class DemoModule(Module):
    """Pretends it can block, and keeps generating traffic."""
    title = "Simulation"

    def block_device(self, dev, on):
        pass

    def block_domain(self, dev, domain, on):
        pass

    def run(self):
        app = self.app
        w = World(app.engine)
        self.ready, self.status = True, ref("sim.status")
        while not self.stopping.wait(8):
            app.engine.last_packet = time.time()
            w.hour(time.time(), .02)


def backfill(app, days=16):
    """Sends the past through the same evaluation that real packets get."""
    hosts = [{"ip": f"192.168.178.{l}", "mac": f"02:00:00:00:01:{l:02x}", "name": n} for n, l, _ in World.DEVICES]
    app.registry.update_hosts(hosts)
    from .threats import parse
    app.threats.replace(parse("demo", "Demo list", "domains", ["demo-botnet.example"]))
    app.threats.replace(parse("demo-ip", "Spamhaus DROP (demo)", "nets", ['{"cidr": "45.148.10.0/24"}', '{"cidr": "77.90.185.0/24"}']))
    from .ipinfo import AsnDb
    app.asn = AsnDb.parse(["45.148.10.0\t45.148.10.255\t48090\tNL\tDEMO-HOSTING\n", "77.90.185.0\t77.90.185.255\t214943\tDE\tDEMO-VPS\n",
                           "47.91.0.0\t47.91.255.255\t45102\tCN\tDEMO-CLOUD\n", "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n"])
    w, now = World(app.engine), time.time()
    start = (now // 3600 - days * 24) * 3600 + 60
    for i in range(days * 24 + 1):
        ts = start + i * 3600
        if ts > now:
            break
        w.hour(ts)
        app.engine.flush(ts + 30)
        if i == 1:
            app.store.x("UPDATE device SET strict=1 WHERE hostname LIKE 'ESP%'")
    w.incidents(now - 1500)
    app.engine.flush(now - 1440)
    app.engine.flush(now - 1320)
    app.engine.flush(now - 1200)
    app.engine.flush(now - 1000)
    app.store.x("UPDATE alert SET state='done' WHERE rule='new_device'")
