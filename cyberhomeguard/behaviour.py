"""Behaviour that stands out without lists: fixed rhythm, random names, suddenly very many targets, worm ports,
scans (many attempts nobody answers), password guessing from outside, ports a device never used before."""
import collections
import statistics

from .names import base_domain, is_ip_label
from .relay import Relay

BAD_PORTS = {23: "Telnet", 2323: "Telnet", 25: "~mail_sending", 445: "~windows_shares", 3389: "~rdp",
             5555: "~adb", 6667: "IRC", 7547: "~router_management"}
MIN_STARTS, NX_WINDOW, NX_LIMIT, TUNNEL_NAMES = 12, 600, 25, 60
WINDOW = 600  # scans and password guessing are counted over ten minutes
SCAN_HOSTS, SCAN_PORTS, GUESSES = 30, 20, 60
WEB_PORTS, WEB_GUESSES = {80, 443}, 240  # apps and sync clients open many connections to a web service
NOT_SCANNED = {443, 853}  # unanswered HTTPS is everyday life (IPv6 trials, blocked devices), scanners use other ports


def rhythm(times):
    """Seconds between two contacts if they follow a fixed rhythm, otherwise None."""
    marks = []
    for t in sorted(times):
        if not marks or t - marks[-1] > 5:  # several connections at once count as one contact
            marks.append(t)
    if len(marks) < MIN_STARTS or marks[-1] - marks[0] < 1800:
        return None
    gaps = [b - a for a, b in zip(marks, marks[1:])]
    mid = statistics.median(gaps)
    if not 20 <= mid <= 3700:
        return None
    off = statistics.median(abs(g - mid) for g in gaps)
    steady = sum(abs(g - mid) <= max(mid * .15, 3) for g in gaps) / len(gaps)
    return mid if off <= max(mid * .08, 2) and steady >= .8 else None


class Behaviour:
    def __init__(self):
        self.starts = collections.OrderedDict()
        self.tunnel = {}
        self.changed, self.nx, self.remotes, self.ports = set(), {}, {}, set()
        self.tries, self.tried, self.knocks, self.knocked = {}, set(), {}, set()
        self.relay = Relay()
        self.used, self.new_ports, self.used_day, self.counted = set(), [], None, {}

    def connection(self, ts, dev, host, remote, port, proto, named, sure=True):
        key = (dev, base_domain(host) if named else remote, port, named)
        q = self.starts.setdefault(key, collections.deque(maxlen=40))
        self.starts.move_to_end(key)
        if len(self.starts) > 5000:
            self.starts.popitem(last=False)
        q.append(ts)
        self.changed.add(key)
        hour, seen = self.remotes.get(dev, (None, None))
        if hour != int(ts // 3600):
            hour, seen = int(ts // 3600), set()
        if len(seen) < 5000:
            seen.add(remote)
        self.remotes[dev] = (hour, seen)
        if proto == 6 and port in BAD_PORTS:
            self.ports.add((dev, port, host))
        if proto == 6 and sure:
            if self.used_day != int(ts // 86400):  # once a day again, so that the last use stays current
                self.used_day, self.used = int(ts // 86400), set()
            if (dev, port) not in self.used and len(self.used) < 50000:
                self.used.add((dev, port))
                self.new_ports.append((dev, port, host))

    def attempt(self, ts, dev, remote, port):
        """Outgoing TCP connection that nobody answered."""
        if port in NOT_SCANNED:
            return
        q = self.tries.setdefault(dev, collections.deque(maxlen=3000))
        q.append((ts, remote, port))
        self.tried.add(dev)

    def accepted(self, ts, dev, remote, port):
        """Connection from the internet that the device accepted."""
        key = (dev, remote, port)
        if key not in self.knocks and len(self.knocks) > 20000:
            self.knocks.clear()
        self.knocks.setdefault(key, collections.deque(maxlen=WEB_GUESSES)).append(ts)
        self.knocked.add(key)

    def failed_lookup(self, ts, dev, name):
        base = base_domain(name)
        if "." not in base or is_ip_label(base):
            return
        q = self.nx.setdefault(dev, {})
        q[base] = ts
        if len(q) > 500:
            for k in [k for k, t in q.items() if ts - t > NX_WINDOW] or list(q)[:100]:
                del q[k]

    def lookup(self, ts, dev, name):
        """Hidden data in DNS: many different, long names under the same domain."""
        base = base_domain(name)
        sub = name[:-len(base)].rstrip(".")
        if len(sub) < 30 or name.endswith((".arpa", ".local")):
            return
        q = self.tunnel.setdefault((dev, base), {})
        if len(q) < 500:
            q[hash(sub)] = (ts, len(sub))

    def check(self, now):
        """Returns (device, rule, target, info). The rules decide what becomes an alert."""
        out = []
        for key in self.changed:
            dev, target, port, named = key
            beat = rhythm(self.starts.get(key, ())) if port not in (53, 123, 853) else None
            if beat:
                out.append((dev, "beacon", target, {"interval": beat, "port": port, "name": named}))
        self.changed = set()
        for dev, port, host in self.ports:
            out.append((dev, "worm_port", host, {"port": port, "service": BAD_PORTS[port]}))
        self.ports = set()
        for dev, (hour, seen) in self.remotes.items():
            if hour == int(now // 3600) and self.counted.get(dev) != (hour, len(seen)):
                self.counted[dev] = (hour, len(seen))  # only when the number changed
                out.append((dev, "many_targets", None, {"count": len(seen)}))
        for dev, port, host in self.new_ports:
            out.append((dev, "port", host, {"port": port}))
        self.new_ports = []
        out += [(dev, "relay", None, info) for dev, info in self.relay.check(now)]
        out += self._scans(now)
        for key in self.knocked:
            dev, remote, port = key
            n = sum(now - t <= WINDOW for t in self.knocks.get(key, ()))
            if n >= (WEB_GUESSES if port in WEB_PORTS else GUESSES):
                out.append((dev, "guessing", f"Port {port}", {"ip": remote, "port": port, "count": n}))
        self.knocked = set()
        for key, q in list(self.tunnel.items()):
            for k in [k for k, (t, _) in q.items() if now - t > NX_WINDOW]:
                del q[k]
            if not q:
                del self.tunnel[key]
            elif len(q) >= TUNNEL_NAMES:
                out.append((key[0], "dns_tunnel", key[1], {"count": len(q), "bytes": sum(n for _, n in q.values())}))
        for dev, names in self.nx.items():
            fresh = [n for n, t in names.items() if now - t <= NX_WINDOW]
            if len(fresh) >= NX_LIMIT:
                out.append((dev, "random_names", None, {"count": len(fresh), "example": fresh[-1]}))
        return out

    def _scans(self, now):
        out = []
        for dev in self.tried:
            recent = [(r, p) for t, r, p in self.tries.get(dev, ()) if now - t <= WINDOW]
            per_port, per_host = collections.defaultdict(set), collections.defaultdict(set)
            for remote, port in recent:
                per_port[port].add(remote)
                per_host[remote].add(port)
            for port, hosts in per_port.items():  # one port on many addresses: looking for victims
                if len(hosts) >= SCAN_HOSTS:
                    out.append((dev, "scan", f"Port {port}", {"port": port, "hosts": len(hosts),
                                                             "examples": sorted(hosts)[:5]}))
            for remote, ports in per_host.items():  # many ports on one address: probing a single machine
                if len(ports) >= SCAN_PORTS:
                    out.append((dev, "scan", remote, {"ip": remote, "ports": len(ports),
                                                      "examples": sorted(ports)[:8]}))
        self.tried = set()
        for dev in [d for d, q in self.tries.items() if not q or now - q[-1][0] > WINDOW]:
            del self.tries[dev]
        return out
