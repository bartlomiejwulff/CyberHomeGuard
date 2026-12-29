"""Maps IP addresses to devices. The key is the MAC address, because IPs (especially IPv6) change."""
import ipaddress
import json
import logging
import socket
import subprocess
import time

from .devices import classify
from .store import local_day

log = logging.getLogger("devices")


def ip_str(raw):
    return str(ipaddress.ip_address(bytes(raw)))


def ip_raw(text):
    return ipaddress.ip_address(text).packed


def mac_str(raw):
    return raw if isinstance(raw, str) else ":".join(f"{b:02x}" for b in raw)


def own_addresses():
    """Reads own addresses and networks via 'ip'; empty without that program."""
    addrs = []
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, timeout=5).stdout
        for link in json.loads(out or b"[]"):
            for a in link.get("addr_info", []):
                addrs.append((a["local"], a["prefixlen"], link.get("address"), a.get("scope")))
    except (OSError, ValueError, subprocess.SubprocessError, KeyError):
        pass
    return addrs


class LocalNets:
    """What is 'ours'? Private networks plus the own IPv6 prefix (widened to /56 because of guest networks)."""

    def __init__(self, extra=()):
        self.fixed = [ipaddress.ip_network(n) for n in (
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7")]
        self.extra = [ipaddress.ip_network(n, strict=False) for n in extra]
        self.v6, self.learned, self.own, self.own_macs, self._cache = [], [], set(), set(), {}
        self.refresh()

    def refresh(self):
        v6, own, macs = [], set(), set()
        for addr, plen, mac, scope in own_addresses():
            if addr.startswith("127.") or addr == "::1":
                continue
            own.add(addr)
            if mac and mac != "00:00:00:00:00:00":
                macs.add(mac)
            if ":" in addr and scope == "global":
                net = ipaddress.ip_network(f"{addr}/{min(plen, 56)}", strict=False)
                if ipaddress.ip_address(addr).is_global:
                    v6.append(net)
        self.own, self.own_macs = own, macs
        if v6 != self.v6:
            self.v6, self._cache = v6, {}

    def learn(self, raw):
        """Remembers the IPv6 network of a device that sits behind our router according to its MAC address."""
        ip = ipaddress.ip_address(bytes(raw))
        if ip.version == 6 and ip.is_global:
            net = ipaddress.ip_network(f"{ip}/64", strict=False)
            if net not in self.learned:
                # The prefix changes on many connections; keeping a few old ones is enough
                self.learned, self._cache = (self.learned + [net])[-6:], {}
                return True
        return False

    def kind(self, raw):
        """'l' local, 'x' external, '-' broadcast/multicast/invalid."""
        k = self._cache.get(raw)
        if k is None:
            ip = ipaddress.ip_address(bytes(raw))
            if ip.is_multicast or ip.is_unspecified or ip.is_loopback or raw == b"\xff" * 4:
                k = "-"
            elif any(ip in n for n in self.fixed + self.extra + self.v6 + self.learned if n.version == ip.version):
                k = "l"
            else:
                k = "x"
            if len(self._cache) > 100000:
                self._cache.clear()
            self._cache[bytes(raw)] = k
        return k


class Registry:
    def __init__(self, store, nets, learn_days, on_new=None):
        self.store, self.nets, self.learn_days = store, nets, learn_days
        self.on_new = on_new or (lambda dev, now: None)
        self.by_ip, self.arp, self.hosts, self.waiting = {}, {}, {}, {}
        self.lock = store.lock  # same lock as the database, otherwise two threads can deadlock
        self.probe = True
        for r in store.q("SELECT ip, device_id FROM addr"):
            self.by_ip[r["ip"]] = r["device_id"]

    def saw_mac(self, ip, mac):
        mac = mac_str(mac)
        if mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            self.arp[ip] = mac

    def cut_off(self, dev):
        """Is the device's internet use blocked in the router? Then nothing it answers reaches the internet."""
        h = self.hosts.get(dev["key"]) if dev.get("key") else None
        return bool(h and h.get("offline"))

    def update_hosts(self, hosts, now=None):
        """hosts: list of dict(ip, mac, name) from an inventory module. With active=False the device is away; its last
        address may belong to another device by now."""
        with self.lock:
            for h in hosts:
                if h.get("mac"):
                    mac = h["mac"].lower()
                    self.hosts[mac] = h
                    if h.get("ip") and h.get("active", True):
                        self.arp[h["ip"]] = mac
                    dev = self.store.one("SELECT * FROM device WHERE key=?", mac)
                    if dev and h.get("name") and dev["hostname"] != h["name"]:
                        self._rename(dev, h["name"])

    def _rename(self, dev, hostname):
        self.store.x("UPDATE device SET hostname=? WHERE id=?", hostname, dev["id"])
        self.classify(dev["id"])

    def classify(self, dev_id, now=None):
        """Sets the category from name, vendor and traffic, unless the user has chosen one."""
        with self.lock:
            dev = self.store.one("SELECT * FROM device WHERE id=?", dev_id)
            if not dev or dev["category_manual"]:
                return
            if dev["key"] in self.nets.own_macs or dev["ip4"] in self.nets.own:
                category, clue = "server", "own"
            else:
                since = local_day(now or time.time()) - 14
                hosts = lambda: {r["host"]: r["n"] for r in self.store.q(
                    "SELECT host, count(*) n FROM target WHERE device_id=? AND day>=? GROUP BY host", dev_id, since)}
                category, clue = classify((dev["name"], dev["hostname"]), dev["mac"], hosts,
                                          dev["category"] if dev["category_by"] == "traffic" else None)
            if (category, clue) != (dev["category"], dev["category_by"]):
                self.store.x("UPDATE device SET category=?, category_by=? WHERE id=?", category, clue, dev_id)
                log.info("device %s: category %s -> %s (%s)", dev_id, dev["category"], category, clue)

    def classify_all(self):
        """Regularly, because traffic only shows after some days what a device is; also covers new rules after an update."""
        for d in self.store.q("SELECT id FROM device WHERE category_manual=0"):
            self.classify(d["id"])

    def lookup(self, ip, now):
        """Device id for a local IP, or None while the mapping is still unclear."""
        with self.lock:
            mac, dev_id = self.arp.get(ip), self.by_ip.get(ip)
            if dev_id:
                if mac and mac not in self._keys(dev_id):
                    return self._assign(ip, mac, now, dev_id)
                return dev_id
            if mac:
                return self._assign(ip, mac, now, None)
            first = self.waiting.setdefault(ip, now)
            if now - first < 60 and self.probe:
                return None
            self.waiting.pop(ip, None)
            # No MAC available: keep IPv4 addresses separately, collect changing IPv6 addresses
            return self._assign(ip, "ip:" + ip if "." in ip else "v6:unknown", now, None)

    _key_cache = None

    def _keys(self, dev_id):
        if self._key_cache is None:
            self._key_cache = {}
        k = self._key_cache.get(dev_id)
        if k is None:
            row = self.store.one("SELECT key FROM device WHERE id=?", dev_id)
            k = self._key_cache[dev_id] = (row["key"],) if row else ()
        return k

    def _assign(self, ip, key, now, old_id):
        st = self.store
        dev = st.one("SELECT * FROM device WHERE key=?", key)
        fresh = dev is None
        old = st.one("SELECT * FROM device WHERE id=?", old_id) if old_id else None
        provisional = old and old["key"] == "ip:" + ip
        if fresh:
            is_mac = not key.startswith(("ip:", "v6:"))
            host = self.hosts.get(key, {}).get("name") if is_mac else None
            own = ip in self.nets.own or key in self.nets.own_macs
            name = "IPv6" if key.startswith("v6:") else None
            dev_id = st.x(
                "INSERT INTO device(key,mac,ip4,hostname,name,first_seen,last_seen,learn_until,protected)"
                " VALUES(?,?,?,?,?,?,?,?,?)", key, key if is_mac else None, ip if "." in ip else None,
                host, name, old["first_seen"] if provisional else now, now,
                old["learn_until"] if provisional else now + self.learn_days * 86400, int(own))
            self.classify(dev_id, now)
        else:
            dev_id = dev["id"]
        if provisional and old_id != dev_id:
            st.merge_device(old_id, dev_id)
            for k, v in list(self.by_ip.items()):
                if v == old_id:
                    self.by_ip[k] = dev_id
        self._key_cache = None
        self.by_ip[ip] = dev_id
        self.waiting.pop(ip, None)
        if fresh and not provisional and not key.startswith("v6:"):
            self.on_new(st.one("SELECT * FROM device WHERE id=?", dev_id), now)
        return dev_id

    def touch(self, seen, now):
        """seen: {ip: device}, stores when it was last seen and the current IPv4."""
        with self.store.tx():
            for ip, dev in seen.items():
                self.store.x("INSERT INTO addr VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET "
                             "device_id=excluded.device_id, last_seen=excluded.last_seen", ip, dev, now)
                if "." in ip:
                    self.store.x("UPDATE device SET last_seen=?, ip4=? WHERE id=?", now, ip, dev)
                else:
                    self.store.x("UPDATE device SET last_seen=? WHERE id=?", now, dev)

    def resolve_neighbours(self):
        """Finds MAC addresses itself: sends an empty UDP packet, then reads the neighbour table."""
        with self.lock:
            todo = list(self.waiting)[:64]
        if not todo:
            return
        for ip in todo:
            try:
                fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                with socket.socket(fam, socket.SOCK_DGRAM) as s:
                    s.sendto(b"", (ip, 9))
            except OSError:
                pass
        time.sleep(1)
        try:
            out = subprocess.run(["ip", "-j", "neigh"], capture_output=True, timeout=5).stdout
            for n in json.loads(out or b"[]"):
                # If the router answers on behalf of the device, its MAC would be wrong; skip router entries
                if n.get("lladdr") and n["dst"] in todo and "router" not in n:
                    self.saw_mac(n["dst"], n["lladdr"])
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            log.debug("neighbour table not readable: %s", e)

    def reverse_names(self):
        """Without an inventory module: ask the router for names via reverse lookup."""
        for d in self.store.q("SELECT * FROM device WHERE hostname IS NULL AND ip4 IS NOT NULL"):
            try:
                name = socket.gethostbyaddr(d["ip4"])[0].split(".")[0]
                if not name.isdigit():
                    self._rename(d, name)
            except OSError:
                pass
