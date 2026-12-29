"""Residential proxies: does a device pass on the traffic of strangers?

A hijacked device (or an app that "shares" bandwidth) keeps a connection to a server of the proxy network. Orders come in
over it, the device fetches the pages from the real targets and sends everything it got back over the same connection.
However well the proxy hides its servers, this leaves a trace in the volumes: what the device receives from many
unrelated targets, it sends on to one server at the same time and in the same amount.

Only volumes are compared, no content. Nothing is learned, so a device that was hijacked before it was first switched on
stands out as well.
"""
import ipaddress

BLOCK, SLOT = 3600, 120      # compared per hour, in steps of two minutes
MIN_BYTES = 2_000_000        # less than this per hour says nothing
MIN_NETS = 20                # orders of strangers lead to many different networks
MAX_TUNNELS = 3              # some proxy networks spread one device over several servers
MIN_OVERLAP, MIN_CORR = .75, .8
HITS, REMEMBER = 2, 86400    # hours with the pattern within a day before it counts
MAX_REMOTES = 5000
NOT_RELAYED = {53, 123, 853}


def network(ip):
    """Neighbouring addresses belong to the same provider: /24 for IPv4, /48 for IPv6."""
    if ":" not in ip:
        return ip.rsplit(".", 1)[0]
    return str(ipaddress.ip_network(f"{ip}/48", strict=False))


def correlation(a, b):
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    va, vb = sum((x - ma) ** 2 for x in a), sum((y - mb) ** 2 for y in b)
    return sum((x - ma) * (y - mb) for x, y in zip(a, b)) / (va * vb) ** .5 if va and vb else 0


def find_relay(flows):
    """flows: {remote: {slot: [up, down]}} of one hour. Returns the finding as a dict or None."""
    total = {r: (sum(v[0] for v in s.values()), sum(v[1] for v in s.values())) for r, s in flows.items()}
    # the server gets much more from the device than it sends, and it is there again and again
    servers = sorted((r for r, (up, down) in total.items() if up > 1.5 * down and up >= MIN_BYTES / MAX_TUNNELS
                      and len(flows[r]) >= 5), key=lambda r: -total[r][0])[:MAX_TUNNELS]
    for n in range(1, len(servers) + 1):
        tunnel = servers[:n]
        passed_on, orders = sum(total[r][0] for r in tunnel), sum(total[r][1] for r in tunnel)
        # A target that alone delivered more than was passed on is the device's own (e.g. a film)
        targets = [r for r, (_, down) in total.items() if r not in tunnel and 0 < down <= passed_on * 1.1]
        fetched, asked = sum(total[r][1] for r in targets), sum(total[r][0] for r in targets)
        if min(passed_on, fetched) < MIN_BYTES or not asked or not 1 / 3 <= orders / asked <= 3:
            continue
        nets = {network(r) for r in targets}
        if len(nets) < MIN_NETS:
            continue
        slots = range(BLOCK // SLOT)
        sent = [sum(flows[r].get(s, (0, 0))[0] for r in tunnel) for s in slots]
        got = [sum(flows[r].get(s, (0, 0))[1] for r in targets) for s in slots]
        overlap = sum(map(min, sent, got)) / max(passed_on, fetched)
        if overlap >= MIN_OVERLAP and correlation(sent, got) >= MIN_CORR:
            return {"server": tunnel[0], "servers": tunnel, "hosts": len(nets), "received": fetched, "sent": passed_on}
    return None


class Relay:
    def __init__(self):
        self.now, self.over = {}, []  # device -> (hour, flows, names); finished hours
        self.hits = {}  # device -> times at which the pattern was seen

    def volume(self, ts, dev, host, remote, port, up, down):
        """Volumes of an outgoing connection since the last call."""
        if port in NOT_RELAYED or not (up or down):
            return
        block = int(ts // BLOCK)
        if dev not in self.now or self.now[dev][0] != block:
            self._close(dev)
            self.now[dev] = (block, {}, {})
        _, flows, names = self.now[dev]
        if remote not in flows and len(flows) >= MAX_REMOTES:
            return
        v = flows.setdefault(remote, {}).setdefault(int(ts % BLOCK // SLOT), [0, 0])
        v[0] += up
        v[1] += down
        names[remote] = host

    def _close(self, dev):
        if dev in self.now:
            self.over.append((dev, *self.now.pop(dev)[1:]))

    def check(self, now):
        """Looks at every hour that is over. Returns (device, finding)."""
        for dev in [d for d, (block, *_) in self.now.items() if block != int(now // BLOCK)]:
            self._close(dev)
        out, over, self.over = [], self.over, []
        for dev, flows, names in over:
            hit = find_relay(flows)
            if not hit:
                continue
            seen = self.hits[dev] = [t for t in self.hits.get(dev, ()) if now - t < REMEMBER] + [now]
            if len(seen) >= HITS:
                out.append((dev, {**hit, "names": [names[r] for r in hit["servers"]]}))
        return out
