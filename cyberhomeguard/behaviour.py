"""Behaviour that stands out without lists: fixed rhythm, random names, suddenly very many targets, worm ports."""
import collections
import statistics

from .names import base_domain, is_ip_label

BAD_PORTS = {23: "Telnet", 2323: "Telnet", 25: "~mail_sending", 445: "~windows_shares", 3389: "~rdp",
             5555: "~adb", 6667: "IRC", 7547: "~router_management"}
MIN_STARTS, NX_WINDOW, NX_LIMIT, TUNNEL_NAMES = 12, 600, 25, 60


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

    def connection(self, ts, dev, host, remote, port, proto, named):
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
            if hour == int(now // 3600):
                out.append((dev, "many_targets", None, {"count": len(seen)}))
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
