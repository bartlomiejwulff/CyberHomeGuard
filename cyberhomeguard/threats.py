"""Matching against lists of known threats. Everything is local: compared here, nothing is reported outside.

The domain list has about 800,000 entries. Instead of the names only 64-bit hashes stay in memory (about 7 MB).
"""
import bisect
import ipaddress
import json
import threading
from array import array

from .names import PROXY_HOSTS, RESOLVER_IPS, is_ip_label, matches


class Source:
    """A loaded list: domains (with subdomains), single IPs, networks or IP with port."""

    def __init__(self, key, title):
        self.key, self.title = key, title
        self.domains, self.ips, self.nets, self.ports = array("q"), set(), ([], []), {}
        self.labels = {}

    def __len__(self):
        return len(self.domains) + len(self.ips) + len(self.nets[0]) + len(self.ports)

    def has_domain(self, host):
        h = hash(host)
        i = bisect.bisect_left(self.domains, h)
        return i < len(self.domains) and self.domains[i] == h

    def has_net(self, version, value):
        starts, ends = self.nets
        i = bisect.bisect_right(starts, (version, value)) - 1
        return i >= 0 and starts[i][0] == version and value <= ends[i]


def parse(key, title, kind, lines):
    s, nets, hashes = Source(key, title), [], []
    for line in lines:
        line = line.strip()
        if not line or line[0] in "#!;":
            continue
        if kind == "domains":
            name = line.lower().removeprefix("*.").rstrip(".")
            if "." in name and " " not in name and "<" not in name:
                hashes.append(hash(name))
        elif kind == "ips":
            try:
                ip = ipaddress.ip_address(line)
            except ValueError:
                continue
            if ip.is_global and line not in RESOLVER_IPS:
                s.ips.add(line)
        elif kind == "nets":
            try:
                row = json.loads(line)
                net = ipaddress.ip_network(row["cidr"])
            except (ValueError, KeyError, TypeError):
                continue
            if net.prefixlen >= 8:
                nets.append(((net.version, int(net.network_address)), int(net.broadcast_address)))
        elif kind == "threatfox":
            typ, _, rest = line.partition("\t")
            ioc, _, malware = rest.partition("\t")
            if typ == "domain":
                hashes.append(hash(ioc))
            else:
                s.ports[ioc] = malware
            s.labels[ioc] = malware
    s.domains = array("q", sorted(set(hashes)))
    nets.sort()
    s.nets = ([n[0] for n in nets], [n[1] for n in nets])
    return s


class Threats:
    def __init__(self, store, proxies=()):
        self.store, self.sources, self.lock = store, {}, threading.Lock()
        self.proxies = PROXY_HOSTS | {p.lower() for p in proxies}
        self.builtin = parse("proxies", "CyberHomeGuard (proxy servers)", "domains", self.proxies)
        self.ignore, self._cache = set(store.get("exceptions", [])), {}

    def replace(self, source):
        with self.lock:
            self.sources = {**self.sources, source.key: source}
            self._cache = {}

    def set_ignore(self, items):
        self.store.set("exceptions", sorted(items))
        with self.lock:
            self.ignore, self._cache = set(items), {}

    def is_proxy(self, host):
        return matches(host, self.proxies)

    def ignored(self, name):
        return matches(name, self.ignore)

    def host(self, host):
        """(list, listed name) for a host name, otherwise None."""
        if not host or is_ip_label(host) or " " in host:
            return None
        hit = self._cache.get(host, 0)
        if hit == 0:
            hit, name = None, host.lstrip("*.")
            parts = name.split(".")
            parents = [".".join(parts[i:]) for i in range(len(parts) - 1)]  # without the bare top-level domain
            if not any(p in self.ignore for p in parents):
                for p in parents:
                    src = next((s for s in (self.builtin, *self.sources.values()) if s.has_domain(p)), None)
                    if src:
                        label = src.labels.get(p)
                        hit = (src.title + (f" ({label})" if label else ""), p)
                        break
            if len(self._cache) > 50000:
                self._cache = {}
            self._cache[host] = hit
        return hit

    def ip(self, ip, port=None):
        """(list, sure?) for an IP. Only a C2 server with a matching port is sure."""
        if not self.sources or ip in self.ignore:
            return None
        addr = ipaddress.ip_address(ip)
        for s in self.sources.values():
            if s.ports and f"{ip}:{port}" in s.ports:
                return f"{s.title} ({s.ports[f'{ip}:{port}']})", True
        for s in self.sources.values():
            if ip in s.ips or s.nets[0] and s.has_net(addr.version, int(addr)):
                return s.title, False
        return None
