"""Own small DNS server: sees every lookup per device and can block domains, without AdGuard.

It forwards queries unchanged and only keeps block lists. In monitor mode nothing is blocked,
not even by a block list; hits are only counted then.
"""
import glob
import os
import select
import socket
import socketserver
import struct
import threading
import time
import urllib.request

from .. import net
from ..names import matches
from ..packets import parse_dns
from ..registry import ip_str
from ..i18n import ref
from . import Module


def load_list(lines):
    """Understands hosts files, plain domain lists and simple ||domain^ rules."""
    out = set()
    for line in lines:
        line = line.split("#")[0].strip().lower()
        if not line or line[0] in "!@[":
            continue
        if line.startswith("||") and line.endswith("^"):
            line = line[2:-1]
        parts = line.split()
        name = parts[1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1") else parts[0]
        if "." in name and not set(name) & set("/*^$|:") and not name.replace(".", "").isdigit():
            out.add(name.strip("."))
    return out


def refuse(query, qend):
    """Builds NXDOMAIN from the query."""
    flags = 0x8180 | (query[2] & 1) << 8 | 3
    return query[:2] + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + query[12:qend]


class DnsServer(Module):
    title = "Own DNS"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.upstream = [(u.rsplit("#", 1) + ["53"])[:2] for u in cfg.get("upstream") or self._router()]
        self.listen, self.port = cfg.get("listen", ["0.0.0.0"]), cfg.get("port", 53)
        self.lists, self.servers = set(), []
        self.slots = threading.BoundedSemaphore(200)

    def _router(self):
        """Without an upstream of its own: ask the FRITZ!Box, as the devices did before."""
        host = ((self.app.cfg.get("module") or {}).get("fritzbox") or {}).get("host")
        return [host.split(":")[0] if host and host.count(":") == 1 else host or net.default_router()]

    def run(self):
        self._load()
        self.servers = []
        try:
            for addr in self.listen:
                fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
                for base, handler in ((socketserver.ThreadingUDPServer, _Udp), (socketserver.ThreadingTCPServer, _Tcp)):
                    cls = type("S", (base,), dict(address_family=fam, allow_reuse_address=True, daemon_threads=True))
                    srv = cls((addr, self.port), handler)
                    srv.module = self
                    self.servers.append(srv)
                    threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.ready = True
            while not self.stopping.wait(86400):
                self._load()
        finally:
            for s in self.servers:
                s.shutdown()
                s.server_close()

    def _load(self):
        found, cache = set(), os.path.join(self.app.data_dir, "lists")
        os.makedirs(cache, exist_ok=True)
        for i, url in enumerate(self.cfg.get("list_urls", [])):
            path = os.path.join(cache, f"url-{i}.txt")
            try:
                with urllib.request.urlopen(url, timeout=60) as r:
                    data = r.read(50_000_000)
                with open(path, "wb") as f:
                    f.write(data)
            except (OSError, ValueError) as e:
                self.log.warning("block list %s not loaded, using the last copy: %s", url, e)
        for path in glob.glob(os.path.join(cache, "*.txt")) + self.cfg.get("list_files", []):
            with open(path, encoding="utf-8", errors="replace") as f:
                found |= load_list(f)
        self.lists = found
        self.status = ref("dns.status", port=self.port, n=len(found))

    def block_domain(self, dev, domain, on):
        pass  # blocks are in the database and checked per query below

    def _blocked(self, client, name):
        if matches(name, self.lists):
            return True
        dev = self.app.registry.by_ip.get(client)
        return bool(dev) and matches(name, self.app.domain_blocks().get(dev, ()))

    def answer(self, query, client, tcp=False):
        q = parse_dns(query)
        if not q or q["response"] or self.app.nets.kind(socket.inet_pton(
                socket.AF_INET6 if ":" in client else socket.AF_INET, client)) == "x":
            return None  # no open resolver
        action = self.app.policy.mode == "action"
        hit = self._blocked(client, q["name"])
        # signal to Firefox not to use its own DNS-over-HTTPS
        if action and (hit or q["name"] == "use-application-dns.net"):
            self.app.engine.on_dns(time.time(), client, q["name"], [], blocked=True)
            return refuse(query, q["qend"])
        reply = self._forward(query, tcp)
        ips = (parse_dns(reply) or {"ips": []})["ips"] if reply else []
        self.app.engine.on_dns(time.time(), client, q["name"], [ip_str(i) for i in ips],
                               rcode=reply[3] & 15 if reply else 0)
        return reply or query[:2] + struct.pack(">HHHHH", 0x8182, 1, 0, 0, 0) + query[12:q["qend"]]

    def _forward(self, query, tcp):
        for host, port in self.upstream:
            try:
                fam = socket.AF_INET6 if ":" in host else socket.AF_INET
                if tcp:
                    with socket.create_connection((host, int(port)), 3) as s:
                        s.sendall(struct.pack(">H", len(query)) + query)
                        return _read_msg(s)
                with socket.socket(fam, socket.SOCK_DGRAM) as s:
                    s.connect((host, int(port)))
                    s.send(query)
                    end = time.monotonic() + 3
                    while (left := end - time.monotonic()) > 0 and select.select([s], [], [], left)[0]:
                        reply = s.recv(65535)
                        if reply[:2] == query[:2]:
                            return reply
            except OSError:
                continue
        return None


def _read_msg(s):
    def need(n):
        buf = b""
        while len(buf) < n:
            part = s.recv(n - len(buf))
            if not part:
                raise OSError("connection closed")
            buf += part
        return buf
    return need(struct.unpack(">H", need(2))[0])


class _Udp(socketserver.BaseRequestHandler):
    def handle(self):
        mod, (data, sock) = self.server.module, self.request
        if not mod.slots.acquire(blocking=False):
            return
        try:
            reply = mod.answer(data, self.client_address[0])
            if reply:
                sock.sendto(reply, self.client_address)
        except OSError:
            pass
        finally:
            mod.slots.release()


class _Tcp(socketserver.BaseRequestHandler):
    def handle(self):
        mod = self.server.module
        self.request.settimeout(5)
        if not mod.slots.acquire(blocking=False):
            return
        try:
            reply = mod.answer(_read_msg(self.request), self.client_address[0], tcp=True)
            if reply:
                self.request.sendall(struct.pack(">H", len(reply)) + reply)
        except OSError:
            pass
        finally:
            mod.slots.release()
