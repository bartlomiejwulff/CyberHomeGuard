"""Feasibility test on your own FRITZ!Box. The output contains no names, targets or credentials.

The core is a cross-check: during the capture the test itself transfers a known amount of data.
Only this way does it show when the packet acceleration of the box routes traffic past the capture.
"""
import collections
import http.client
import ssl
import threading
import time

from . import packets as P
from . import quic
from .module import secret
from .module.fritzbox import FILTER, INFO, Client
from .registry import LocalNets, ip_str

CANDIDATES = ["1-lan", "3-0", "2-0", "3-17"]
HOST, DOWN, UP = "speed.cloudflare.com", 20_000_000, 5_000_000
ENOUGH = 80  # percent

HELP = """
The capture is incomplete: the box routes traffic past it via packet acceleration.
Cross-check:
  1. Open http://{host}/support.lua (Help and Info > FRITZ!Box Support)
  2. Packet acceleration: choose "packet acceleration inactive", apply the setting
  3. Run cyberhomeguard test-fritzbox again
The setting costs CPU power of the box and only lasts until its next restart."""


def transfer():
    """Downloads 20 MB and uploads 5 MB; returns (peers, bytes down, bytes up, (Mbit/s down, up))."""
    peers, got, speed = set(), 0, []
    for up in (False, True):
        c = http.client.HTTPSConnection(HOST, timeout=30, context=ssl.create_default_context())
        c.connect()
        peers.add(c.sock.getpeername()[0])
        t0 = time.monotonic()
        if up:
            c.request("POST", "/__up", b"0" * UP, {"Content-Type": "application/octet-stream"})
        else:
            c.request("GET", f"/__down?bytes={DOWN}", headers={"User-Agent": "cyberhomeguard-test"})
        r = c.getresponse()
        while chunk := r.read(65536):
            got += 0 if up else len(chunk)
        if r.status != 200:
            raise OSError(f"test server answers with {r.status}")
        speed.append((UP if up else got) * 8e-6 / max(time.monotonic() - t0, .001))
        c.close()
    return peers, got, UP, tuple(speed)


def run(cfg, seconds=15, out=print, transfer=transfer):
    mc = cfg["module"].get("fritzbox")
    if not mc:
        out("The section [module.fritzbox] is missing in the configuration.")
        return 1
    host = mc.get("host", "fritz.box")
    c = Client(host, mc.get("user", ""), secret(mc), mc.get("tr064_port", 49000))
    nets = LocalNets(cfg["network"]["local_nets"])
    out(f"{'FRITZ!Box':<23}{host}")
    try:
        c.login()
        out(f"{'Login':<23}ok")
    except Exception as e:
        out(f"{'Login':<23}ERROR: {e}")
        return 1
    ok = True
    for label, fn in (
            ("Model", lambda: (lambda i: f"{i.get('NewModelName')}, FRITZ!OS {i.get('NewSoftwareVersion')}")(c.call(INFO, "GetInfo"))),
            ("Device list", lambda: f"ok, {len(c.hosts())} entries"),
            ("Blocking (query only)", lambda: _filter(c))):
        try:
            out(f"{label:<23}{fn()}")
        except Exception as e:
            ok = False
            out(f"{label:<23}ERROR: {e}")
    base = c.cpu()
    out(f"{'CPU according to box':<23}{_pct(base)}\n")
    out(f"For each interface {DOWN // 10**6} MB are downloaded from {HOST} and {UP // 10**6} MB are uploaded there.\n"
        "Seen = which share of it the capture showed.\n")
    try:
        out(f"Speed without capture: {_speed(transfer()[3])}\n")
    except Exception as e:
        out(f"Speed without capture: not measurable ({e})\n")
    results, snaplen = [], mc.get("snaplen", 1600)
    for iface in CANDIDATES:
        r = _try(c, iface, nets, seconds, transfer, snaplen)
        if isinstance(r, str):
            out(f"{iface:<7}{r}")
            continue
        results.append((iface, r))
        inner = "" if r["inner"] else ", only with the public IP"
        seen = r["error"] or f"downloaded {r['down']:.0f} %, uploaded {r['up']:.0f} %{inner}"
        out(f"{iface:<7}Seen: {seen}\n       Speed: {_speed(r['speed'])}\n       {r['clients']} devices, SNI {r['sni']}, QUIC {r['quic']}, DNS {r['dns']}, "
            f"{r['packets']} packets, type {r['link']}, own traffic {r['self']:.0f} %")
    try:
        before = c.wan_bytes()
        _, down, up, _ = transfer()
        time.sleep(min(seconds, 6))
        d, u = ((b - a) % 2 ** 32 for a, b in zip(before, c.wan_bytes()))
        out(f"\nFRITZ!Box counters     downloaded {100 * d / down:.0f} %, uploaded {100 * u / up:.0f} %")
    except Exception as e:
        out(f"\nFRITZ!Box counters     not usable ({e})")

    usable = [(i, r) for i, r in results if r["clients"]]
    if not usable:
        out("\nNo internal devices were visible on any interface.")
        return 1
    full = lambda r: r["inner"] and min(r["down"], r["up"]) >= ENOUGH
    best = max(usable, key=lambda x: (full(x[1]), x[1]["self"] < 30, x[1]["link"] == P.DLT_ETHERNET, x[1]["clients"]))
    if snaplen > 512:
        r = _try(c, best[0], nets, seconds, transfer, 512)
        out(f"Speed on {best[0]} with snaplen = 512: {r if isinstance(r, str) else _speed(r['speed'])}")
    out(f"\nRecommendation: interface = \"{best[0]}\"")
    if any(r["error"] for _, r in usable):
        out("The test transfer did not work, so nothing can be said about completeness.")
        return 1
    if not full(best[1]) and best[1]["inner"] and best[1]["up"] >= ENOUGH and best[1]["down"] >= 50:
        out("The capture is well usable: uploads are almost complete, a part is missing with fast downloads.")
        return 0 if ok else 1
    if not full(best[1]):
        out(HELP.format(host=host))
        return 1
    out("The capture is complete.")
    return 0 if ok else 1


def _speed(v):
    return f"download {v[0]:.0f} Mbit/s, upload {v[1]:.0f} Mbit/s" if v else "not measured"


def _pct(v):
    return "not readable" if v is None else f"{v:.0f} %"


def _filter(c):
    ip = next(h["ip"] for h in c.hosts() if h["ip"])
    c.call(FILTER, "GetWANAccessByIP", NewIPv4Address=ip)
    return "ok"


def _try(c, iface, nets, seconds, transfer, snaplen):
    job = {}

    def work():
        time.sleep(min(seconds / 10, 1.5))  # give the capture a head start
        try:
            job["result"] = transfer()
        except Exception as e:
            job["error"] = f"test transfer failed ({e})"
        job["end"] = time.monotonic()

    try:
        with c.capture(iface, snaplen) as resp:
            reader, n, size, own = P.PcapReader(resp.read1), collections.Counter(), 0, 0
            clients, hello, t0 = set(), {}, time.monotonic()
            vol = collections.Counter()  # (peer, direction, visible inside) -> bytes of large packets
            t = threading.Thread(target=work, daemon=True)
            t.start()
            for _, data, origlen in reader:
                n["packets"] += 1
                size += origlen
                p = P.parse(reader.linktype, data)
                if p:
                    src, dst, proto, sport, dport, _, off, end, _ = p
                    ks, kd = nets.kind(src), nets.kind(dst)
                    if origlen > 200 and proto == P.TCP:
                        if dport == 443 and kd == "x":
                            vol[bytes(dst), "up", ks == "l"] += origlen
                        elif sport == 443 and ks == "x":
                            vol[bytes(src), "down", kd == "l"] += origlen
                    if ks == "l" and kd == "x":
                        clients.add(bytes(src))
                        if proto == P.TCP and dport == 443 and off < end:
                            key = (bytes(src), sport, bytes(dst))
                            buf = hello.get(key, b"")
                            if buf is not None and len(buf) < 8000:
                                buf += bytes(data[off:end])
                                r = P.tls_sni(buf)
                                n["sni"] += isinstance(r, str)
                                hello[key] = buf if r is P.INCOMPLETE else None
                        if proto == P.UDP and dport == 443 and off < end and data[off] & 0xC0 == 0xC0:
                            n["quic"] += bool(quic.crypto_frames(data[off:end]))
                    if proto == P.UDP and sport == 53:
                        n["dns"] += 1
                    if sport in (80, 443) and ks == "l" and ip_str(dst) in nets.own:
                        own += origlen
                now = time.monotonic()
                if ("end" in job and now - t0 > seconds and now - job["end"] > min(seconds / 5, 2)) or now - t0 > 150:
                    break
            t.join(60)
            c.stop_capture(iface)
        if not n["packets"]:
            return "busy, the box does not start a capture. Is the service still running?"
    except Exception as e:
        return f"not usable ({e}). Is a capture already running there, e.g. the service itself?"
    out = {"link": reader.linktype, "packets": n["packets"], "sni": n["sni"], "dns": n["dns"], "quic": n["quic"],
           "clients": len(clients), "self": 100 * own / max(size, 1), "down": 0, "up": 0, "speed": None,
           "inner": False, "error": job.get("error") or (None if "result" in job else "test transfer not finished")}
    if "result" in job:
        peers, down, up, out["speed"] = job["result"]
        total = lambda way, inner: sum(b for (ip, w, i), b in vol.items() if w == way and i == inner and ip_str(ip) in peers)
        out["inner"] = total("down", True) + total("up", True) > 0 or total("down", False) == 0
        out["down"] = min(100, 100 * total("down", out["inner"]) / down)
        out["up"] = min(100, 100 * total("up", out["inner"]) / up)
    return out
