"""The core: packets -> connections -> totals per device and target -> rules."""
import collections
import logging
import socket
import threading
import time

from . import packets as P
from . import payload
from . import quic
from .behaviour import Behaviour
from .names import normalize
from .registry import ip_raw, ip_str
from .store import local_day

log = logging.getLogger("engine")

IDLE, MAX_FLOWS, MAX_DNS = 180, 60000, 100000


# Ports on which a service typically listens. Whoever uses them is usually the server.
SERVICES = {21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 445, 465, 554, 587, 853, 993, 995, 1194, 1723, 1883, 3074, 3306,
            3389, 3478, 5000, 5001, 5060, 5222, 5223, 5228, 5349, 5432, 5900, 8000, 8080, 8081, 8443, 8883, 8888,
            9000, 9443, 19302, 21116, 21117, 51820}


def _dns_blocked(old, blocked, ev):
    """Blocked state of two lookups of the same name. A bare question (no answer seen) does not count; otherwise one
    lookup with a usable address means contact was possible."""
    if old[5].get("question"):
        return blocked
    if ev.get("question"):
        return old[3]
    return blocked and old[3]


class Flow:
    """One connection. how: syn = handshake seen (sure), service = learned service in the house, port = inferred from
    the ports, first = who sent first (UDP), unknown = no clues. answered/refused: reply of the device in the house, for
    outgoing connections answered = the other side replied. tried = counted as an unanswered attempt.
    cut = the router reset an incoming connection the device had accepted, before anything got through.
    talked = the remote side sent content."""
    __slots__ = ("up", "down", "new", "name", "src", "first", "last", "inbound", "buf", "seq", "deep", "how",
                 "answered", "refused", "ev", "keep", "total", "tried", "cut",
                 "talked")

    def __init__(self, ts, inbound, how="unknown"):
        self.up = self.down = 0
        self.new, self.name, self.src, self.first, self.last = True, None, None, ts, ts
        self.inbound, self.buf, self.seq, self.deep, self.how = inbound, None, None, None, how
        self.answered = self.refused = self.tried = self.cut = self.talked = False
        self.ev, self.keep, self.total = None, None, [0, 0]  # ev: packet headers as evidence, keep: what they are collected for

    @property
    def sure(self):
        return self.how in ("syn", "service")


PROTO = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}
ATTEMPT_WAIT = 8  # seconds without an answer after which an outgoing TCP attempt counts as unanswered
BOX_TTL = 63  # TTL of packets the router itself sends into the home network; nothing from the internet arrives so high
SINKHOLES = frozenset({"0.0.0.0", "::", "127.0.0.1", "::1"})  # addresses that stand for "blocked"
HOLD_DNS = 45  # seconds a DNS hit waits for the block information from AdGuard
EVIDENCE_FIRST, EVIDENCE_MAX = 8, 300


def guess_direction(proto, out, flags, cport, rport, listening):
    """(inbound?, reason) for the first packet seen of a connection. cport = port in the house."""
    if proto == P.TCP:
        if flags & 0x12 == 0x02:  # SYN without ACK: the sender opens the connection
            return not out, "syn"
        if flags & 0x12 == 0x12:  # SYN+ACK: the sender is the server
            return out, "syn"
    if listening:
        return True, "service"
    if rport in SERVICES and cport not in SERVICES:
        return False, "port"
    if cport in SERVICES and rport not in SERVICES:
        return True, "port"
    if proto == P.UDP:  # whoever sends first started it; hardly anything unsolicited gets through NAT
        return not out, "first"
    if cport >= 32768 > rport:  # operating systems usually pick source ports from 32768 or 49152
        return False, "port"
    if rport >= 32768 > cport:
        return True, "port"
    return False, "unknown"


Event = collections.namedtuple("Event", "device host remote port proto up down conns src inbound")


class Engine:
    def __init__(self, store, registry, nets, rules, threats):
        self.store, self.reg, self.nets, self.rules = store, registry, nets, rules
        self.flows, self.dns, self.dns_any = {}, collections.OrderedDict(), collections.OrderedDict()
        self.threats, self.behaviour, self.hits, self.failed = threats, Behaviour(), {}, []
        self.exposed = {}
        self.lookups, self.deep, self.listening = [], {}, set()
        self.evidence_on, self.linktype, self.evid = True, 1, {}  # deep: {IP as bytes: MAC} of devices whose content is analysed
        self.dnsq = collections.Counter()
        self.held = {}  # totals of IPs whose device is still unclear
        self.lock = threading.RLock()
        self.stats = collections.Counter()
        self.started, self.last_packet, self.lag, self._mindiff = time.time(), 0, 0.0, None
        self.dns_seen_at, self._raw_mac, self.router_mac = {}, {}, None
        self.blocked_names = collections.OrderedDict()  # listed names that were recently answered as blocked
        self.filtered, self.filter_log = collections.OrderedDict(), False  # names a DNS filter says it blocked
        self.sinkholes = SINKHOLES  # AdGuard may add addresses of its own
        self.watch, self.watch_last = set(), 0  # self check of the capture: counted address, time of its last packet

    # ------------------------------------------------------------ input

    def live_packet(self, ts, data, origlen, linktype):
        # The source's clock may be wrong: we use ours and only compare the lag
        now = time.time()
        diff = now - ts
        if self._mindiff is None or diff < self._mindiff:
            self._mindiff = diff
        self.lag, self.last_packet = diff - self._mindiff, now
        self.packet(now, data, origlen, linktype)

    def packet(self, ts, data, origlen, linktype):
        self.stats["packets"] += 1
        p = P.parse(linktype, data)
        if not p:
            return
        src, dst, proto, sport, dport, flags, off, end, smac = p
        ks, kd = self.nets.kind(src), self.nets.kind(dst)
        if smac:
            if ks == "x" and kd == "l":
                self.router_mac = smac
            elif ks == "x" and kd == "x" and self.router_mac and len(src) == 16:
                # Without IPv6 in this container we do not know the prefix in the house. The router's MAC
                # tells which side is ours.
                inside = dst if smac == self.router_mac else src if data[:6] == self.router_mac else None
                if inside is not None and self.nets.learn(inside):
                    log.info("IPv6 network in the house detected")
                    ks, kd = self.nets.kind(src), self.nets.kind(dst)
        if smac and ks == "l":
            if self._raw_mac.get(src) != smac:
                if len(self._raw_mac) > 20000:
                    self._raw_mac.clear()
                self._raw_mac[bytes(src)] = bytes(smac)
                self.reg.saw_mac(ip_str(src), smac)
        if proto == P.UDP and (sport == 53 or dport == 53) and off < end:
            self._dns_packet(ts, src, dst, sport, ks, kd, data[off:end])
        if ks == "l" and kd == "x":
            out, client, cport, remote, rport = True, src, sport, dst, dport
        elif ks == "x" and kd == "l":
            out, client, cport, remote, rport = False, dst, dport, src, sport
        else:
            if ks == "x":  # internet traffic we cannot map to a device (e.g. IPTV via multicast)
                self.stats["unassigned"] += origlen
            return
        self.stats["bytes"] += origlen
        if not out and remote in self.watch:
            self.stats["watched"] += origlen
            self.watch_last = ts
        key = (client, cport, remote, rport, proto)
        with self.lock:
            f = self.flows.get(key)
            if f is None:
                inbound, how = guess_direction(proto, out, flags, cport, rport, (client, cport, proto) in self.listening)
                f = self.flows[key] = Flow(ts, inbound, how)
                if self.evidence_on:
                    f.ev = []
                if client in self.deep and rport not in (53, 853):
                    f.deep = payload.Stream(cport if inbound else rport, self.deep[client], inbound)
            f.last = ts
            if f.ev is not None and len(f.ev) < (EVIDENCE_MAX if f.keep else EVIDENCE_FIRST):
                f.ev.append((ts, bytes(data[:off]), origlen))  # headers only, without content
                self.linktype = linktype
            if proto == P.TCP and flags & 2 and not f.sure:  # handshake seen after all: correct the direction
                f.inbound, f.how = (not out) if not flags & 0x10 else out, "syn"
                if f.deep is not None and f.deep.n == 0:
                    f.deep.inbound, f.deep.port = f.inbound, cport if f.inbound else rport
            if out and f.inbound and not f.answered:
                if proto == P.TCP and flags & 4 and not flags & 2:
                    f.refused = True
                elif proto == P.UDP or flags & 0x12 == 0x12 or off < end:
                    f.answered, f.refused = True, False
                    if f.sure and len(self.listening) < 5000:
                        self.listening.add((client, cport, proto))
            elif not out and not f.inbound and not f.answered and not flags & 4:
                f.answered = True  # anything but a RST: somebody is there
            elif (not out and f.inbound and f.answered and proto == P.TCP and flags & 4 and not f.talked
                  and (P.ttl(linktype, data) or 0) >= BOX_TTL):
                # A reset "from the internet" that is only one hop away comes from the FRITZ!Box itself: it let the
                # request in (port forwarding) but stopped the device's answer, e.g. because its internet access
                # is blocked. The other side never got a connection.
                f.answered, f.cut = False, True
            if not out and off < end:
                f.talked = True
            deep = f.deep
            if deep is not None and not deep.done and proto in (P.TCP, P.UDP):
                try:
                    if proto == P.TCP:
                        # the "client" is whoever opened the connection
                        deep.tcp(out != f.inbound, flags, flags >> 8, bytes(data[off:end]))
                    elif off < end:
                        deep.udp(out, bytes(data[off:end]))
                except Exception:
                    deep.done = True
                    self.stats["deep_errors"] += 1
                    log.debug("content not analysable", exc_info=True)
            if out:
                f.up += origlen
                f.total[0] += origlen
                if f.name is None and off < end and not f.inbound:
                    if rport == 443 and proto == P.TCP:
                        self._hello(f, data, off, end)
                    elif rport == 443 and proto == P.UDP:
                        self._quic(f, data[off:end])
                    elif rport == 80 and proto == P.TCP:
                        f.name = P.http_host(bytes(data[off:end]))
                        f.src = "http" if f.name else None
            else:
                f.down += origlen
                f.total[1] += origlen

    def _hello(self, f, data, off, end):
        # Because of post-quantum keys a ClientHello often no longer fits into one packet
        if f.buf is False:
            return
        f.buf = (f.buf or b"") + bytes(data[off:end])
        sni = P.tls_sni(f.buf)
        if sni is P.INCOMPLETE and len(f.buf) < 16384:
            return
        f.buf = False
        if isinstance(sni, str):
            f.name, f.src = sni, "sni"

    def _quic(self, f, payload):
        if f.buf is False:
            return
        frags = quic.crypto_frames(payload)
        if f.buf is None:
            f.buf, f.seq = {}, 0
        f.seq += 1
        if frags:
            f.buf.update(frags)
            name = quic.sni(f.buf)
            if isinstance(name, str):
                f.name, f.src = name, "quic"
        if f.name or f.seq >= 8:
            f.buf = False

    def _dns_packet(self, ts, src, dst, sport, ks, kd, payload):
        msg = P.parse_dns(payload)
        if not msg:
            return
        if msg["response"] and kd == "l":
            self.on_dns(ts, ip_str(dst), msg["name"], [ip_str(i) for i in msg["ips"]], count=ks == "l",
                        house=ks == "l", rcode=msg["rcode"])
        elif not msg["response"] and ks == "l" and kd == "x":
            self.on_dns(ts, ip_str(src), msg["name"], [], house=False, answer=False)

    def on_dns(self, ts, client, name, ips, blocked=False, count=True, house=True, rcode=0, answer=True):
        """Also the input for modules (own DNS, AdGuard). client is an IP as text. answer=False: only the question
        was seen, the answer is still to come."""
        name = P.clean_host(name.encode("ascii", "ignore"))
        if not name:
            return
        if blocked:
            self.filter_said(ts, name)
        # Answers that lead nowhere (0.0.0.0 or ::, REFUSED) are blocked, even without a message from the filter.
        # This way the capture recognises blocks by AdGuard, Pi-hole or the FRITZ!Box parental controls.
        blocked = blocked or rcode == 5 or bool(ips) and all(i in self.sinkholes for i in ips)
        with self.lock:
            self.stats["dns"] += 1
            if house:  # only then do we know what a device normally resolves via DNS
                self.dns_seen_at[client] = ts
            if count and not name.endswith((".arpa", ".local", ".fritz.box", ".lan")):
                self.dnsq[(client, self.label(name), blocked)] += 1
                if len(name) > 40 and len(self.lookups) < 10000:
                    self.lookups.append((ts, client, name))
                if rcode == 3 and not blocked and len(self.failed) < 10000:
                    self.failed.append((ts, client, name))
            hit = self.threats.host(name)
            if hit:
                # No contact if a filter blocked it or the answer holds no usable address: 0.0.0.0 or ::, NXDOMAIN,
                # REFUSED, or an empty answer. The last one is what AdGuard gives for blocked HTTPS/SVCB lookups
                # (type 65), which modern devices send next to A/AAAA.
                # An address in the house is a filter's own page, not the listed server.
                usable = [i for i in ips if i not in self.sinkholes and self.nets.kind(ip_raw(i)) == "x"]
                stopped = blocked or rcode == 3 or (answer and not usable)
                if stopped:
                    self.blocked_names[name] = ts
                    self.blocked_names.move_to_end(name)
                    while len(self.blocked_names) > 20000:
                        self.blocked_names.popitem(last=False)
                ev = {"kind": "dns", "time": ts, "name": name, "blocked": stopped}
                if not answer:
                    ev["question"] = True  # answer still to come: says nothing about blocked or not
                self._hit(client, "domain", name, hit, 53, None, stopped, ev=ev)
            for ip in ips:
                if ip in self.sinkholes:
                    continue
                self.dns[(client, ip)] = self.dns_any[ip] = name
                self.dns.move_to_end((client, ip))
                self.dns_any.move_to_end(ip)
            while len(self.dns) > MAX_DNS:
                self.dns.popitem(last=False)
            while len(self.dns_any) > MAX_DNS:
                self.dns_any.popitem(last=False)

    def filter_said(self, ts, name):
        """A DNS filter reports that it blocked this name. It counts whatever answer the filter is set to give
        (NXDOMAIN, REFUSED, an address of its own)."""
        name = P.clean_host(name.encode("ascii", "ignore"))
        with self.lock:
            self.filter_log = True
            self.filtered[name] = ts
            self.filtered.move_to_end(name)
            while len(self.filtered) > 20000:
                self.filtered.popitem(last=False)

    def label(self, host):
        """Folds random-looking name parts, except for list hits: there the exact name counts."""
        return host if self.threats.host(host) else normalize(host)

    @staticmethod
    def _way(f):
        if not f.inbound:
            return "out" if f.sure else "out?"
        return "in" if f.answered else "in-refused" if f.refused else "in-cut" if f.cut else "in-unanswered"

    def _hit(self, client, kind, indicator, hit, port, name, blocked=False, way="out", ev=None, flow=None):
        key = (client, kind, indicator)
        old = self.hits.get(key)
        if old and kind == "domain":
            if port == 53 and old[1] != 53:
                return  # a real connection counts more than the lookup for it
            if port == 53 and old[1] == 53:
                if (ev or {}).get("question") and not old[5].get("question"):
                    return  # the answered lookup says more than a bare question
                blocked = _dns_blocked(old, blocked, ev or {})
                ev = {**(ev or {}), "count": old[5].get("count", 1) + 1}
        if old and kind == "ip":
            # several connections with the same address in one round: the one that says most counts
            weight = lambda sure, w: (sure, not w.startswith("in-"))
            if weight(hit[1], way) < weight(old[0][1], old[4]):
                return
        if old or len(self.hits) < 5000:
            self.hits[key] = (hit, port, name, blocked, way, ev or {})
            if flow is not None and flow.ev is not None and not way.startswith("in-"):
                flow.keep = indicator

    def _requeue(self, later):
        """Queues held-back hits again. Call outside the database lock."""
        with self.lock:
            for key, info in later:
                if key not in self.hits:
                    self.hits[key] = info
                elif key[1] == "domain" and info[1] == 53 and self.hits[key][1] == 53:
                    new = self.hits[key]
                    self.hits[key] = (*new[:3], _dns_blocked(info, new[3], new[5]), new[4],
                                      {**new[5], "count": new[5].get("count", 1) + info[5].get("count", 1)})

    @staticmethod
    def detail(f, key, remote, extra=None):
        """What is known about a connection, for alerts. key = (client, local port, remote, remote port, proto)."""
        d = {"kind": "connection", "time": f.first, "direction": "in" if f.inbound else "out", "sure": f.sure,
             "reason": f.how, "remote": remote, "remote_port": key[3], "local_port": key[1],
             "proto": PROTO.get(key[4], str(key[4])), "sent": f.total[0], "received": f.total[1]}
        if f.name:
            d["name"] = f.name
        if f.inbound:
            d["answer"] = "accepted" if f.answered else "refused" if f.refused else "cut" if f.cut else "none"
        return {**d, **(extra or {})}

    # ------------------------------------------------------------ evaluation

    def flush(self, now):
        sums, conns, notes, tries, knocks = collections.defaultdict(lambda: [0, 0, 0]), [], [], [], []
        with self.lock:
            overload = len(self.flows) > MAX_FLOWS
            for key, f in list(self.flows.items()):
                dead = now - f.last > (20 if overload else IDLE)
                if (not f.inbound and f.how == "syn" and key[4] == P.TCP and not f.answered and not f.tried
                        and now - f.first >= ATTEMPT_WAIT):
                    f.tried = True  # SYN sent, nobody answered: what scans look like
                    tries.append((f.first, ip_str(key[0]), ip_str(key[2]), key[3]))
                ready = f.inbound and (f.answered or f.refused or now - f.first > 3)  # wait for the device's reply
                if (f.up or f.down) and (f.name or ready or dead or now - f.first > 5):
                    client, remote = ip_str(key[0]), ip_str(key[2])
                    if f.inbound:
                        host, src = f"~inbound|{key[1]}", "inbound" if f.answered else "unanswered"
                        if f.new:
                            if hit := self.threats.ip(remote):
                                self._hit(client, "ip", remote, hit, key[1], None, way=self._way(f),
                                          ev=self.detail(f, key, remote), flow=f)
                            if f.answered and f.sure and key[4] == P.TCP:
                                self.exposed.setdefault((client, key[1]), self.detail(f, key, remote))
                                knocks.append((f.first, client, remote, key[1]))
                    else:
                        if f.name is None:
                            name = self.dns.get((client, remote))
                            f.src = "dns" if name else None
                            if not name and (name := self.dns_any.get(remote)):
                                f.src = "dns-other"
                            f.name = name
                        host, src = f.name or remote, f.src
                        if f.name is None:  # try again later in case DNS arrives
                            src = None
                        if f.new:
                            conns.append((f.first, client, host, remote, key[3], key[4], f.name is not None, f.sure))
                            hit = self.threats.host(f.name) if f.name else None
                            if hit:
                                self._hit(client, "domain", f.name, hit, key[3], None, ev=self.detail(f, key, remote),
                                          flow=f)
                            elif hit := self.threats.ip(remote, key[3]):
                                self._hit(client, "ip", remote, hit, key[3], f.name, way=self._way(f),
                                          ev=self.detail(f, key, remote), flow=f)
                    if f.deep is not None and f.deep.notes:
                        ev = self.detail(f, key, remote)
                        notes += [(client, self.label(host), key[3], f.inbound, *n, ev) for n in f.deep.notes]
                        f.deep.notes = []
                    s = sums[(client, self.label(host), remote, key[3], key[4], src, f.inbound)]
                    s[0] += f.up
                    s[1] += f.down
                    s[2] += f.new
                    f.up = f.down = 0
                    f.new = False
                    if f.keep and f.ev:
                        self.evid.setdefault((client, f.keep), []).extend(f.ev)
                        f.ev = []
                    elif not f.keep:
                        f.ev = None
                if dead:
                    del self.flows[key]
            dnsq, self.dnsq = self.dnsq, collections.Counter()
            hits, self.hits = self.hits, {}
            lookups_failed = self._really_failed(now)
            failed, self.failed = [x[:3] for x in lookups_failed if x[3]], [x[:3] for x in lookups_failed if not x[3]]
            lookups, self.lookups = self.lookups, []
            exposed, self.exposed = self.exposed, {}
            evid, self.evid = self.evid, {}

        for (client, *rest), s in sums.items():
            h = self.held.setdefault(client, {}).setdefault(tuple(rest), [0, 0, 0])
            for i in range(3):
                h[i] += s[i]
        for (client, host, blocked), n in dnsq.items():
            d = self.held.setdefault(client, {})
            d[("dns", host, blocked)] = d.get(("dns", host, blocked), 0) + n

        events, seen, hour, day = [], {}, int(now // 3600), local_day(now)
        with self.store.tx():
            for client in list(self.held):
                dev = self.reg.lookup(client, now)
                if dev is None:
                    continue
                seen[client] = dev
                for k, v in self.held.pop(client).items():
                    if k[0] == "dns":
                        self._add_target(day, dev, k[1], dns=v, blocked=v if k[2] else 0)
                        self._log(now, dev, k[1], "", 53, 17, "dns", 0, 0, 0, v)
                        events.append(Event(dev, k[1], None, 53, 0, 0, 0, v, "blocked" if k[2] else "dnsq", False))
                        continue
                    host, remote, port, proto, src, inbound = k
                    self.store.x("INSERT INTO traffic(hour,device_id,up,down,conns) VALUES(?,?,?,?,?) ON CONFLICT(hour,device_id) DO UPDATE SET "
                                 "up=up+excluded.up, down=down+excluded.down, conns=conns+excluded.conns",
                                 hour, dev, *v)
                    self._add_target(day, dev, host, *v)
                    self._log(now, dev, host, remote, port, proto, "in" if inbound else "out", *v, 0)
                    events.append(Event(dev, host, remote, port, proto, v[0], v[1], v[2], src, inbound))
                    if not inbound:
                        self.behaviour.relay.volume(now, dev, host, remote, port, v[0], v[1])
            find = lambda c: seen.get(c) or self.reg.by_ip.get(c) or self.reg.lookup(c, now)
            bad, later = [], []
            for (client, kind, indicator), info in hits.items():
                if kind == "domain" and info[1] == 53 and not info[3] and info[5].get("question"):
                    # Only the question was seen. Wait for the answer, or for AdGuard's log, which comes late.
                    seen_block = self.blocked_names.get(indicator) or self.filtered.get(indicator)
                    if seen_block and abs(seen_block - info[5].get("time", now)) < 600:
                        info = (*info[:3], True, info[4], {**info[5], "blocked": True})
                    elif now - info[5].get("time", now) < HOLD_DNS:
                        # AdGuard delivers its log with a delay: wait briefly whether the lookup was blocked
                        later.append(((client, kind, indicator), info))
                        continue
                dev = find(client)
                if dev:
                    bad.append((dev, kind, indicator, *info))
                else:  # device still unclear: try again next round
                    later.append(((client, kind, indicator), info))
            for ts, client, host, remote, port, proto, named, sure in conns:
                if dev := find(client):
                    self.behaviour.connection(ts, dev, host, remote, port, proto, named, sure)
            for ts, client, remote, port in tries:
                if dev := find(client):
                    self.behaviour.attempt(ts, dev, remote, port)
            for ts, client, remote, port in knocks:
                if dev := find(client):
                    self.behaviour.accepted(ts, dev, remote, port)
            for ts, client, name in failed:
                if dev := find(client):
                    self.behaviour.failed_lookup(ts, dev, name)
            for ts, client, name in lookups:
                if dev := find(client):
                    self.behaviour.lookup(ts, dev, name)
            reach = []
            for (client, port), ev in exposed.items():
                if dev := find(client):
                    reach.append((dev, port, ev))
            for (client, indicator), pkts in evid.items():
                if dev := find(client):
                    self._evidence(dev, indicator, pkts, now)
            found = []
            for client, *n in notes:
                if dev := find(client):
                    found.append((dev, *n))
            self.reg.touch(seen, now)
        if later:
            self._requeue(later)
        dns_ok = {seen[c] for c, t in self.dns_seen_at.items() if c in seen and now - t < 86400}
        self.rules.threats(bad, now)
        self.rules.insights(found, now)
        self.rules.reachable(reach, now)
        self.rules.evaluate(events, dns_ok, now)
        self.rules.behaviour(self.behaviour.check(now), dns_ok, now)
        self.choose_deep()
        return events

    def _really_failed(self, now):
        """Failed lookups as (time, client, name, decided?). A filter that answers NXDOMAIN looks the same as a domain
        that does not exist; its log tells the difference, but comes late."""
        out = []
        for ts, client, name in self.failed:
            said = self.filtered.get(name)
            if said is None or abs(said - ts) > 600:
                out.append((ts, client, name, not self.filter_log or now - ts >= HOLD_DNS))
        return out

    def choose_deep(self):
        """Which devices may have their content analysed? Only explicitly chosen categories, never unknown ones."""
        wanted = [k for k in self.rules.settings()[1]["content_categories"] if k != "unknown"]
        new = {}
        if wanted:
            for r in self.store.q(f"SELECT a.ip, d.mac FROM addr a JOIN device d ON d.id=a.device_id WHERE d.category IN "
                                  f"({','.join('?' * len(wanted))})", *wanted):
                fam = socket.AF_INET6 if ":" in r["ip"] else socket.AF_INET
                new[socket.inet_pton(fam, r["ip"])] = r["mac"]
        self.deep = new
        self.evidence_on = bool(self.rules.settings()[1].get("evidence", True))

    def _log(self, now, dev, host, remote, port, proto, way, up, down, conns, dns):
        """Per-minute history for the timeline of alerts; deleted after three days."""
        self.store.x("INSERT INTO history VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id,minute,host,remote,port,dir) "
                     "DO UPDATE SET up=up+excluded.up, down=down+excluded.down, conns=conns+excluded.conns, "
                     "dns=dns+excluded.dns", int(now // 60), dev, host, remote or "", port, proto, way, up, down, conns, dns)

    def _evidence(self, dev, indicator, pkts, now):
        """Stores packet headers as pcap, opens in Wireshark. At most 2 MB per device and target."""
        import hashlib
        import os
        import struct
        folder = os.path.join(self.store_dir, "evidence")
        os.makedirs(folder, exist_ok=True)
        name = f"{dev}-{hashlib.sha1(indicator.encode()).hexdigest()[:12]}.pcap"
        path = os.path.join(folder, name)
        new = not os.path.exists(path)
        if not new and os.path.getsize(path) > 2_000_000:
            return
        with open(path, "ab") as f:
            if new:
                f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, self.linktype))
            for ts, head, size in pkts:
                f.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(head), size) + head)
        self.store.x("INSERT INTO evidence VALUES(?,?,?,?,?) ON CONFLICT(device_id,indicator) DO UPDATE SET "
                     "packets=packets+excluded.packets, changed=excluded.changed", dev, indicator, name, len(pkts), now)

    def _add_target(self, day, dev, host, up=0, down=0, conns=0, dns=0, blocked=0):
        self.store.x("INSERT INTO target VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(day,device_id,host) DO UPDATE SET "
                     "up=up+excluded.up, down=down+excluded.down, conns=conns+excluded.conns, "
                     "dns=dns+excluded.dns, blocked=blocked+excluded.blocked",
                     day, dev, host, up, down, conns, dns, blocked)

