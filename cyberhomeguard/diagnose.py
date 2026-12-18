"""Why does the capture break off? Tries variants one by one and shows only numbers, no names or targets."""
import glob
import http.client
import os
import threading
import time
import urllib.parse

from . import __version__
from .module import secret
from .module.fritzbox import INFO, Client
from .packets import PcapError, PcapReader


def others():
    """Running CyberHomeGuard (or old Heimwaechter) processes on this machine, except ourselves and our parents."""
    own, pid = set(), os.getpid()
    while pid > 1:
        own.add(pid)
        try:
            with open(f"/proc/{pid}/stat") as f:
                pid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    found = []
    for p in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(p, "rb") as f:
                args = f.read().split(b"\0")
            n = int(p.split("/")[2])
            if n not in own and b"-m" in args and (b"cyberhomeguard" in args or b"heimwaechter" in args):
                found.append(str(n))
        except OSError:
            pass
    return found


def attempt(c, iface, seconds=8, during=None, **params):
    """A capture at the lowest level: returns one line with everything the box does."""
    q = {"sid": c.sid, "capture": "Start", "snaplen": 1600, "filter": "", "ifaceorminor": iface, **params}
    q = {k: v for k, v in q.items() if v is not None}
    u = urllib.parse.urlsplit(c.web)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=40)
    t0 = time.monotonic()
    since = lambda: time.monotonic() - t0
    n = size = 0
    first = None
    try:
        conn.request("GET", "/cgi-bin/capture_notimeout?" + urllib.parse.urlencode(q))
        r = conn.getresponse()
        head = f"HTTP {r.status}, answer after {since():.1f} s"
        raw = []

        def read(k):
            data = r.read1(k)
            if len(raw) < 1:
                raw.append(data)
            return data
        if during:
            threading.Thread(target=during, daemon=True).start()
        try:
            reader = PcapReader(read)
        except PcapError:
            text = (raw[0] if raw else b"")[:80].decode("latin-1").replace(c.sid or "-", "…")
            return False, f"{head}, no capture but {text!r}" if text else f"{head}, empty answer"
        for _, data, _ in reader:
            n += 1
            size += len(data)
            first = first if first is not None else since()
            if since() > seconds:
                return True, f"{head}, first packet after {first:.1f} s, {n} packets, {size / 1e6:.1f} MB, ran until the end"
        when = f"first packet after {first:.1f} s, {n} packets" if n else "only the file header"
        return False, f"{head}, {when}, BOX ABORTS after {since():.1f} s"
    except TimeoutError:
        return False, f"silence after {since():.1f} s ({n} packets)"
    except (OSError, http.client.HTTPException, PcapError) as e:
        return False, f"error after {since():.1f} s: {type(e).__name__} {e} ({n} packets)"
    finally:
        conn.close()


def run(cfg, out=print, short=8, long=90, pause=5):
    mc = cfg["module"].get("fritzbox") or {}
    new = lambda: Client(mc.get("host", "fritz.box"), mc.get("user", ""), secret(mc), mc.get("tr064_port", 49000))
    c = new()
    out(f"CyberHomeGuard {__version__}")
    rest = others()
    out("Other CyberHomeGuard processes here: " + (", ".join(rest) if rest else "none"))
    if rest:
        out("Please stop them first (systemctl stop cyberhomeguard) and start the diagnosis again.")
        return 1
    try:
        i = c.call(INFO, "GetInfo")
        up = int(i.get("NewUpTime") or 0)
        out(f"{i.get('NewModelName')}, FRITZ!OS {i.get('NewSoftwareVersion')}, box up for {up // 3600} h {up % 3600 // 60} min")
    except Exception as e:
        out(f"device info: {e}")
    try:
        c.login()
    except Exception as e:
        out(f"login: {e}")
        return 1
    out(f"capture page: {c.capture_page()}\n")

    def step(label, fn):
        ok, text = fn()
        out(f"{label:<26}{text}")
        time.sleep(pause)
        return ok

    good = step("1  2-0 as in the service", lambda: attempt(c, "2-0", short))
    step("2  2-0 once more", lambda: attempt(c, "2-0", short))
    step("3  2-0 without filter", lambda: attempt(c, "2-0", short, filter=None))
    step("4  2-0 short packets", lambda: attempt(c, "2-0", short, snaplen=256))
    step("5  2-0 port 443 only", lambda: attempt(c, "2-0", short, filter="tcp port 443"))
    step("6  3-0", lambda: attempt(c, "3-0", short))
    step("7  1-lan", lambda: attempt(c, "1-lan", short))
    step("8  3-17", lambda: attempt(c, "3-17", short))
    c.logout()
    c.login()
    good = step("9  2-0 new session", lambda: attempt(c, "2-0", short)) or good
    if not good:
        out("\nNo long run, because 2-0 never ran stably.")
        return 1

    marks, t0 = [], time.monotonic()

    def disturb():
        """The same side activity as in the service, spaced out, so an abort can be attributed."""
        def mark(name, fn):
            try:
                fn()
                marks.append(f"{time.monotonic() - t0:.0f} s {name}")
            except Exception as e:
                marks.append(f"{time.monotonic() - t0:.0f} s {name} ({e})")
        time.sleep(long * .2)
        mark("device list", c.hosts)
        time.sleep(long * .2)
        mark("counters", c.wan_bytes)
        time.sleep(long * .2)
        second = new()
        mark("second login", second.login)
        time.sleep(long * .1)
        mark("its logout", second.logout)
    out(f"\nlong run of {long} s with the side activity of the service ...")
    t0 = time.monotonic()
    ok = step("10 2-0 long run", lambda: attempt(c, "2-0", long, during=disturb))
    out("   meanwhile: " + ", ".join(marks))
    c.logout()
    return 0 if ok else 1
