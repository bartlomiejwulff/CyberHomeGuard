"""FRITZ!Box: live capture, device list and internet block per device. Only built-in means, no modification."""
import hashlib
import http.client
import os
import json
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from ..packets import PcapError, PcapReader
from ..i18n import ref
from ..net import bare_host
from . import Module, secret
from .fritztls import CertChanged, Connection, FritzError, Handler, Pins

HOSTS = "urn:dslforum-org:service:Hosts:1"
FILTER = "urn:dslforum-org:service:X_AVM-DE_HostFilter:1"
WAN = "urn:dslforum-org:service:WANCommonInterfaceConfig:1"
INFO = "urn:dslforum-org:service:DeviceInfo:1"
CHECK_HOST, CHECK_BYTES = "speed.cloudflare.com", 10_000_000  # self check of the capture
CHECK_AFTER_START, CHECK_AFTER_RESTART, CHECK_EVERY = 120, 300, 6 * 3600
COVERAGE_LOW, COVERAGE_OK = 60, 75  # below 60 % counts as incomplete, and only from 75 % on as fine again
MAIL_AGAIN = 7 * 86400  # the same note about the capture at most once a week
CONFIRM_AFTER = 600  # a self check that loses packets is repeated after 10 minutes before anyone is told
BUSY = 0.9  # load per processor core from which on this computer itself is the bottleneck
CHECK_RATE = 3_000_000  # bytes per second: slow enough for the capture of small boxes, the test takes about 4 s
ACCEL_BELOW, COMPLETE_FROM = 20, 85  # percent of the test download that shows up in the capture


SOAP, SOAP_TLS = 49000, 49443  # ports for TR-064
FALLBACK = "3-0"  # shows smaller volumes in tests, but the same devices and targets
STALL = 45  # this long the capture may be silent before reconnecting


def _text(why):
    """English text of a reason, for the log."""
    from ..i18n import t
    return t("en", why["k"], **why.get("p", {}))


class Feedback(Exception):
    """The capture on the LAN interface is capturing its own stream."""


class Busy(FritzError):
    pass


def login_response(challenge, password):
    """Answer to the login challenge: PBKDF2 from FRITZ!OS 7.24, MD5 before."""
    if challenge.startswith("2$"):
        _, it1, salt1, it2, salt2 = challenge.split("$")
        h1 = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt1), int(it1))
        h2 = hashlib.pbkdf2_hmac("sha256", h1, bytes.fromhex(salt2), int(it2))
        return f"{salt2}${h2.hex()}"
    pw = "".join(c if ord(c) < 256 else "." for c in password)
    return challenge + "-" + hashlib.md5(f"{challenge}-{pw}".encode("utf-16-le")).hexdigest()


class Digest(urllib.request.HTTPDigestAuthHandler):
    """The standard library version fails with non-ASCII characters in the password."""

    def get_algorithm_impls(self, algorithm):
        fn = {"MD5": hashlib.md5, "SHA": hashlib.sha1, "SHA-256": hashlib.sha256}.get(algorithm)
        if not fn:
            raise FritzError(f"unknown authentication algorithm {algorithm}")
        hashed = lambda x: fn(x.encode()).hexdigest()
        return hashed, lambda secret_, data: hashed(f"{secret_}:{data}")


class Client:
    """pins: talk HTTPS and accept only the certificates remembered there; None = HTTP."""

    def __init__(self, host, user, password, port=None, timeout=15, pins=None):
        self.host, self.user, self.password, self.timeout, self.pins = host, user, password, timeout, pins
        scheme = "https" if pins else "http"
        self.port = SOAP_TLS if pins and port in (None, SOAP) else port or SOAP
        self.web = f"{scheme}://{re.sub('^https?://', '', host).rstrip('/')}"
        name = urllib.parse.urlsplit(self.web).hostname or ""
        self.soap_base = f"{scheme}://{f'[{name}]' if ':' in name else name}:{self.port}"
        self.sid, self._urls, self._lock = None, None, threading.Lock()
        pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        pm.add_password(None, self.soap_base, user, password)
        # never via a system proxy: the box is in the local network
        direct = [urllib.request.ProxyHandler({})] + ([Handler(pins)] if pins else [])
        self.plain = urllib.request.build_opener(*direct)
        self.digest = urllib.request.build_opener(*direct, Digest(pm))

    @classmethod
    def configured(cls, mc, cfg):
        """mc: the section [module.fritzbox] of cfg, possibly with unsaved values.
        An address with https:// counts like the setting."""
        host = mc.get("host") or "fritz.box"
        tls = mc.get("https", False) or host.startswith("https://")
        return cls(host, mc.get("user", ""), secret(mc), mc.get("tr064_port"),
                   pins=Pins(cfg["general"]["data_dir"]) if tls else None)

    def connection(self, timeout):
        """A bare connection to the web interface of the box, for the diagnosis."""
        netloc = urllib.parse.urlsplit(self.web).netloc
        return (Connection(netloc, self.pins, timeout=timeout) if self.pins
                else http.client.HTTPConnection(netloc, timeout=timeout))

    def login(self):
        url = self.web + "/login_sid.lua?version=2"
        root = ET.fromstring(self.plain.open(url, timeout=self.timeout).read())
        wait = int(root.findtext("BlockTime") or 0)
        if wait:
            raise FritzError(f"the FRITZ!Box blocks logins for another {wait} seconds")
        form = urllib.parse.urlencode({"username": self.user, "response": login_response(
            root.findtext("Challenge"), self.password)}).encode()
        root = ET.fromstring(self.plain.open(url, form, timeout=self.timeout).read())
        sid = root.findtext("SID") or "0" * 16
        if set(sid) == {"0"}:
            raise FritzError("login rejected. Are user and password correct, and does the user have the permission "
                             "'FRITZ!Box Settings'?")
        self.sid = sid
        return sid

    def capture(self, interface, snaplen=1600):
        """Opens the live capture. Closing the connection ends it."""
        try:
            return self._capture(interface, snaplen)
        except TimeoutError as e:
            raise Busy(f"interface {interface} delivers nothing. Is another capture already running there?") from e

    def _cgi_stop(self, timeout, **q):
        # The box often only answers once the capture has really ended. The command takes effect right away,
        # so do not wait for it.
        q = urllib.parse.urlencode({"sid": self.sid or self.login(), "capture": "Stop", **q})
        try:
            self.plain.open(f"{self.web}/cgi-bin/capture_notimeout?{q}", timeout=timeout).close()
        except OSError:
            pass

    def _buttons(self):
        form = urllib.parse.urlencode({"sid": self.sid or self.login(), "page": "cap", "xhr": 1, "xhrId": "all"}).encode()
        try:
            page = self.plain.open(self.web + "/data.lua", form, timeout=self.timeout).read().decode("utf-8", "replace")
        except OSError:
            return None
        buttons = {}
        for tag in re.findall(r"<(?:button|input)\b[^>]*>", page.replace('\\"', '"')):
            at = dict(re.findall(r'(\w+)="([^"]*)"', tag))
            if "id" in at and "value" in at:
                buttons[at["id"]] = at["value"]
        return buttons

    def capture_page(self):
        """Short summary of the capture page for the diagnosis."""
        b = self._buttons()
        if b is None:
            return "not readable"
        return ", ".join(sorted(v for k, v in b.items() if k.startswith("uiStart_"))) or "no buttons recognised"

    def stop_capture(self, interface):
        """Ends one capture. The details needed are on the capture page of the box; False = unknown."""
        buttons = self._buttons() or {}
        for key, value in buttons.items():
            if key.startswith("uiStart_") and value == interface:
                parts = buttons.get("uiStop_" + key[8:], "").split(";")
                if len(parts) == 3:
                    self._cgi_stop(6, type=parts[0], minor=parts[1], iface=parts[2])
                    return True
        return False

    def stop_captures(self):
        """Ends all captures on the box, including stuck ones."""
        self._cgi_stop(4, iface="stopall")

    def logout(self):
        """Do not pile up sessions, the box only allows a limited number."""
        sid, self.sid = self.sid, None
        if sid:
            try:
                self.plain.open(f"{self.web}/login_sid.lua?version=2&logout=1&sid={sid}", timeout=5).close()
            except OSError:
                pass

    def keepalive(self):
        if self.sid:
            self.plain.open(f"{self.web}/login_sid.lua?version=2&sid={self.sid}", timeout=self.timeout).close()

    def _capture(self, interface, snaplen):
        if not self.sid:
            self.login()
        q = urllib.parse.urlencode({"sid": self.sid, "capture": "Start", "snaplen": snaplen, "filter": "",
                                    "ifaceorminor": interface})
        r = self.plain.open(f"{self.web}/cgi-bin/capture_notimeout?{q}", timeout=STALL)
        if "html" in r.headers.get("Content-Type", ""):
            r.close()
            self.sid = None
            raise FritzError(f"interface {interface} delivers no capture")
        return r

    def call(self, service, action, **args):
        with self._lock:
            if self._urls is None:
                desc = ET.fromstring(self.plain.open(self.soap_base + "/tr64desc.xml", timeout=self.timeout).read())
                self._urls = {}
                for s in desc.iter():
                    if s.tag.endswith("}service"):
                        kids = {k.tag.split("}")[1]: k.text for k in s}
                        self._urls[kids["serviceType"]] = kids["controlURL"]
        if service not in self._urls:
            raise FritzError(f"the FRITZ!Box does not offer {service.split(':')[-2]}. Is access for applications allowed "
                             "(Home Network > Network > Network Settings)?")
        body = "".join(f"<{k}>{v}</{k}>" for k, v in args.items())
        xml = ('<?xml version="1.0" encoding="utf-8"?><s:Envelope '
               'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
               's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
               f'<u:{action} xmlns:u="{service}">{body}</u:{action}></s:Body></s:Envelope>')
        req = urllib.request.Request(self.soap_base + self._urls[service], xml.encode(), {
            "Content-Type": 'text/xml; charset="utf-8"', "SoapAction": f"{service}#{action}"})
        try:
            root = ET.fromstring(self.digest.open(req, timeout=self.timeout).read())
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            try:
                msg = next(x.text for x in ET.fromstring(text).iter() if x.tag.endswith("errorDescription"))
            except (ET.ParseError, StopIteration):
                msg = "login rejected" if e.code == 401 else f"HTTP {e.code}"
            raise FritzError(f"{action}: {msg}") from e
        out = {}
        for el in root.iter():
            if el.tag.startswith("New"):
                out[el.tag] = el.text or ""
        return out

    def hosts(self):
        path = self.call(HOSTS, "X_AVM-DE_GetHostListPath")["NewX_AVM-DE_HostListPath"]
        root = ET.fromstring(self.plain.open(self.soap_base + path, timeout=self.timeout).read())
        # offline: internet use is blocked in the box (by hand, by an access profile or by us); its answers stay inside
        return [{"ip": i.findtext("IPAddress"), "mac": i.findtext("MACAddress"),
                 "name": i.findtext("X_AVM-DE_FriendlyName") or i.findtext("HostName"),
                 "offline": i.findtext("X_AVM-DE_WANAccess") == "denied" or i.findtext("X_AVM-DE_Disallow") == "1"}
                for i in root.iter("Item")]

    def uptime(self):
        """Seconds since the box was started."""
        return int(self.call(INFO, "GetInfo")["NewUpTime"])

    def wan_bytes(self):
        """(received, sent) according to the box; 32-bit counters, so they wrap around."""
        return (int(self.call(WAN, "GetTotalBytesReceived")["NewTotalBytesReceived"]),
                int(self.call(WAN, "GetTotalBytesSent")["NewTotalBytesSent"]))

    def cpu(self):
        """CPU load in percent according to the energy monitor; None if the firmware delivers it differently."""
        try:
            form = urllib.parse.urlencode({"sid": self.sid or self.login(), "page": "ecoStat"}).encode()
            data = json.loads(self.plain.open(self.web + "/data.lua", form, timeout=self.timeout).read())
            series = data["data"]["cpuutil"]["series"][0]
            return float(series[-1])
        except (KeyError, IndexError, ValueError, TypeError, OSError):
            return None


class FritzBox(Module):
    title = "FRITZ!Box"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.client = Client.configured(cfg, app.cfg)
        self.interface = cfg.get("interface", "1-lan")
        self.fallback = cfg.get("fallback_interface", FALLBACK)  # "" = never fall back
        self.stream, self.capture_state, self.hosts_state = None, ref("fb.capture_off"), ref("fb.hosts_unread")
        self.running = False
        self.active = None
        self.coverage, self.coverage_why, self._wan, self._sum, self._low = None, "", None, [0, 0, 0], False
        # Self check: None = not done, "on" = packet acceleration on, "lossy" = the box loses packets, "ok" = complete
        self.check, self.check_pct, self._check_due, self._checked, self._uptime = None, None, None, 0, None
        self.check_busy, self._confirm = False, False
        self.check_wait = 10  # seconds the capture may arrive late

    def start(self):
        super().start()
        if self.cfg.get("capture", True):
            threading.Thread(target=self._capture_loop, name="capture", daemon=True).start()

    def run(self):  # inventory
        while not self.stopping.is_set():
            try:
                hosts = self.client.hosts()
            except CertChanged:  # needs the user: monitoring stands still until the new certificate is confirmed
                self.ready, self.status = False, ref("fb.why.cert")
                self._tell("cert", ref("fb.cert_subject"), ref("fb.cert_text"))
                self.stopping.wait(30)
                continue
            self.app.registry.update_hosts(hosts)
            self.ready, self.hosts_state = True, ref("fb.hosts", n=len(hosts))
            self._state(self.capture_state)
            for _ in range(4):
                if self.cfg.get("capture", True):
                    self._check_coverage()
                if self.stopping.wait(30):
                    return

    def _check_coverage(self):
        """Compares the capture with the counters of the box. After a restart of the box packet acceleration is on
        again, and the capture suddenly shows only fractions. That must not go unnoticed."""
        try:
            wan = self.client.wan_bytes()
        except (FritzError, KeyError, ValueError, OSError) as e:
            self.log.debug("WAN counters: %s", e)
            return
        self._restart_check()
        self._run_check()
        st = self.app.engine.stats
        now, old = (wan, (st["bytes"], st["unassigned"]), self.running and self.active == self.interface), self._wan
        self._wan = now
        if not old or not (old[2] and now[2]):
            return
        box = sum((b - a) % 2 ** 32 for a, b in zip(old[0], now[0]))
        if box > 3e9:  # counters were reset
            return
        self._sum[0] += box
        self._sum[1] += now[1][0] - old[1][0]
        self._sum[2] += now[1][1] - old[1][1]
        if self._sum[0] < 100e6:
            return
        self.coverage = min(100, round(100 * self._sum[1] / self._sum[0]))
        other, self._sum = min(100, round(100 * self._sum[2] / self._sum[0])), [0, 0, 0]
        low = self.coverage < COVERAGE_LOW or (self._low and self.coverage < COVERAGE_OK)  # no flapping around 60 %
        if not low:
            self.coverage_why = ""
        elif self.check == "lossy":
            self.coverage_why = self._lossy()
        elif other > 20:
            self.coverage_why = ref("fb.coverage_unassigned", other=other)
        else:
            self.coverage_why = ref("fb.coverage_missing")
        self._state(self.capture_state)
        if low and not self._low:
            if self.cfg.get("self_check", True) and time.time() - self._checked > CHECK_EVERY:
                self._check_due = time.time()  # first find out whether it matters, then report
                self._run_check()
            if self.check == "lossy":
                self.coverage_why = self._lossy()
            if self.check in (None, "lossy") and not self._confirm:  # "on" was reported by the check, "ok" means
                self._mail_coverage()                                    # nothing to do; a repeat is still due
        self._low = low

    def _mail_coverage(self):
        self._tell("coverage:" + (self.coverage_why or {}).get("k", ""), ref("fb.coverage_subject"),
                   ref("fb.coverage_text", n=self.coverage, why=self.coverage_why))

    def _lossy(self):
        if self.check_busy:
            return ref("fb.capture_lossy_busy", n=self.check_pct)
        small = self.cfg.get("snaplen", 1600) <= 512  # then that tip is used up
        return ref("fb.capture_lossy_small" if small else "fb.capture_lossy", n=self.check_pct)

    def _tell(self, key, subject, text):
        """Mails a note about the capture, the same one at most once a week, also across restarts. The overview
        always shows the current state; a mail each time the share wobbles helps nobody."""
        sent, now = dict(self.app.store.get("fb_mailed", {})), time.time()
        if now - sent.get(key, 0) < MAIL_AGAIN:
            self.log.info("note about the capture not mailed again within a week: %s", key)
            return
        sent[key] = now
        self.app.store.set("fb_mailed", sent)
        self.app.message(subject, text)

    @staticmethod
    def load():
        """Load of this computer per processor core (1.0 = fully busy), None if unknown."""
        try:
            return os.getloadavg()[0] / (os.cpu_count() or 1)
        except OSError:
            return None

    def _restart_check(self):
        """A restart of the box turns packet acceleration on again: check a few minutes later."""
        try:
            up = self.client.uptime()
        except (FritzError, KeyError, ValueError, OSError):
            return
        if self._uptime is not None and up < self._uptime:
            self.log.info("FRITZ!Box was restarted, checking the capture again in a few minutes")
            self._check_due = time.time() + CHECK_AFTER_RESTART
        self._uptime = up

    def _run_check(self):
        if (not self.cfg.get("self_check", True) or self._check_due is None or time.time() < self._check_due
                or not (self.running and self.active == self.interface)):
            return
        self._check_due, self._checked = None, time.time()
        verdict, pct = self.self_check()
        if verdict is None:
            self._confirm = False
            return
        if verdict == "lossy" and not self._confirm:
            # Once is no proof: a short peak (much traffic, a busy computer) also loses packets. Ask again later.
            self.log.info("self check lost packets, repeating it in %d minutes before telling anyone",
                          CONFIRM_AFTER // 60)
            self._confirm, self._check_due = True, time.time() + CONFIRM_AFTER
            return
        confirmed, self._confirm = self._confirm, False
        before, self.check, self.check_pct = self.check, verdict, pct
        if verdict == "on" and before != "on":
            self.app.message(ref("fb.accel_subject"), ref("fb.accel_on"))
        if confirmed and verdict == "lossy" and self._low:
            self.coverage_why = self._lossy()
            self._mail_coverage()
        self._state(self.capture_state)

    def self_check(self):
        """Downloads 10 MB itself and counts how much of it shows up in the capture. Returns (verdict, percent):
        "ok" = complete; "on" = packet acceleration: the capture only sees the start of the connection, then nothing;
        "lossy" = packets are missing all along, the box cannot keep up; None = no verdict possible.
        VPN, guest network and the box's own traffic play no part, only this one download counts."""
        e = self.app.engine
        try:
            start, end, got = self.download(e)
            self.stopping.wait(self.check_wait)  # the capture arrives with a delay
            seen, last = e.stats["watched"], e.watch_last - e.lag
        except (OSError, ssl.SSLError, http.client.HTTPException) as x:
            self.log.info("self check not possible: %s", x)
            return None, None
        finally:
            e.watch = set()
        if not got:
            return None, None
        pct = min(100, round(100 * seen / got))
        until = max(0, min(100, round(100 * (last - start) / max(end - start, .001)))) if seen else 0
        if pct >= COMPLETE_FROM:
            verdict = "ok"
        elif not seen:
            verdict = None  # not even the start: that is not packet acceleration (e.g. capture of another network)
        elif pct < ACCEL_BELOW and until < 50:
            verdict = "on"  # start seen, then nothing more: the rest went past the capture
        else:
            verdict = "lossy"
        load = self.load()
        self.check_busy = verdict == "lossy" and load is not None and load >= BUSY
        self.log.info("self check: %d %% of a test download arrived in the capture, the last part at %d %% of its "
                      "duration, load %s per core (%s)", pct, until, "?" if load is None else f"{load:.1f}",
                      verdict or "no verdict")
        return verdict, pct

    @staticmethod
    def download(engine, rate=CHECK_RATE):
        """Test download over IPv4 (always assignable in the home network), slowed down so that a box that simply
        cannot copy fast enough is not mistaken for packet acceleration. Returns (start, end, bytes)."""
        ip = socket.getaddrinfo(CHECK_HOST, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)  # small window: the sender follows our pace
        raw.settimeout(30)
        with engine.lock:
            engine.watch, engine.watch_last, engine.stats["watched"] = {socket.inet_aton(ip)}, 0, 0
        c = http.client.HTTPSConnection(CHECK_HOST, timeout=30)
        try:
            raw.connect((ip, 443))
            c.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=CHECK_HOST)
            start = time.time()
            c.request("GET", f"/__down?bytes={CHECK_BYTES}", headers={"User-Agent": "cyberhomeguard-check"})
            r, got = c.getresponse(), 0
            while chunk := r.read(16384):
                got += len(chunk)
                time.sleep(len(chunk) / rate)
            if r.status != 200:
                raise OSError(f"test server answers with {r.status}")
            return start, time.time(), got
        finally:
            c.close()
            raw.close()

    def _capture_loop(self):
        wait, stage, stopped_at, ended_at = 5, 0, 0, 0
        while not self.stopping.is_set():
            t0 = time.monotonic()
            got, why = self._attempt(self.interface)
            if self.stopping.is_set():
                break
            if got and why["k"] == "fb.why.feedback" and self.fallback and self.fallback != self.interface:
                # The capture stream itself is being captured: give the own interface a break, then try again
                self.log.warning("capture on %s captures itself, falling back to %s for 5 minutes", self.interface,
                                 self.fallback)
                self._state(ref("fb.interrupted", why=why))
                got, other = self._attempt(self.fallback, limit=300)
                if not got:
                    self.log.warning("no capture on %s: %s", self.fallback, _text(other))
                    self.stopping.wait(60)
                continue
            if got:  # ran and broke off
                stage = 0
                wait, ended_at = (5 if got > 1000 else min(wait * 2, 60)), time.monotonic()
                self.log.warning("capture interrupted after %s packets and %.0f s: %s. Retrying in %s s",
                                 got, time.monotonic() - t0, _text(why), wait)
                self._state(ref("fb.interrupted", why=why))
                self.stopping.wait(wait)
                continue
            # Not a single packet. An empty answer means: another capture is running there. Only a file header: unclear.
            self.log.warning("no capture on %s: %s", self.interface, _text(why))
            self._state(ref("fb.interrupted", why=why))
            if why["k"] not in ("fb.why.busy", "fb.why.aborts"):  # login or network: do not hammer
                wait = min(max(wait, 15) * 2, 300)
                self.stopping.wait(wait)
                continue
            now = time.monotonic()
            foreign = ended_at and now - ended_at < 180  # just ended: someone else wants to capture
            if stage > 1 and now - stopped_at > 900:
                stage = 0
            if why["k"] == "fb.why.busy" and not foreign and stage < 2:  # first end the one, next time all
                stage, stopped_at = stage + 1, now
                if self._unblock(stage):
                    continue
            if self.fallback and self.interface != self.fallback:
                self.log.info("falling back to %s for 5 minutes", self.fallback)
                got, other = self._attempt(self.fallback, limit=300)
                if got and not self.stopping.is_set():
                    wait = 5
                    continue
                self.log.warning("no capture on %s: %s", self.fallback, _text(other))
            wait = min(wait * 2, 60)
            self._state(ref("fb.interrupted", why=why))  # the reason of the own interface, not of the fallback
            self.stopping.wait(wait)
        self.client.logout()

    def _unblock(self, stage):
        """Ends the old capture. True if another attempt is worthwhile."""
        try:
            if stage == 1 and self.client.stop_capture(self.interface):
                self.log.info("ended the old capture on %s, trying again", self.interface)
            else:
                self.log.info("ending all captures of the FRITZ!Box, trying again")
                self.client.stop_captures()
        except Exception as e:
            self.log.warning("ending failed: %s", e)
            return False
        self.client.logout()
        self.stopping.wait(2)
        return True

    def _attempt(self, interface, limit=None):
        """One capture from start to end: (number of packets, reason for the end as a translatable message)."""
        before, why = self.app.engine.stats["packets"], ref("fb.why.ended")
        try:
            self._capture(interface, limit)
        except TimeoutError:
            why = ref("fb.why.stall", s=STALL, iface=interface)
        except Busy:
            why = ref("fb.why.busy", iface=interface)
        except Feedback:
            why = ref("fb.why.feedback", iface=interface)
        except CertChanged:
            why = ref("fb.why.cert")
        except Exception as e:
            why = ref("fb.why.error", error=str(e))
        finally:
            self.running = False
        got = self.app.engine.stats["packets"] - before
        if not got and why["k"] == "fb.why.ended":
            why = ref("fb.why.aborts", iface=interface)
        if not self.stopping.is_set():
            self.client.logout()
        return got, why

    def _state(self, text):
        self.capture_state = text
        cover = "" if self.coverage is None else ref("fb.coverage_checked" if self.check == "ok" else "fb.coverage",
                                                     n=self.coverage)
        self.status = ref("fb.status", capture=text, cover=cover, hosts=self.hosts_state)

    def _capture(self, interface=None, limit=None):
        interface = interface or self.interface
        engine, own = self.app.engine, {socket.inet_aton(a) for a in self.app.nets.own if "." in a}
        box = self._box_ip()
        with self.client.capture(interface, self.cfg.get("snaplen", 1600)) as r:
            self.stream, self.active = r, interface
            try:
                reader = PcapReader(r.read1)
            except (TimeoutError, PcapError) as e:
                raise Busy(f"interface {interface} delivers nothing ({e}). Is another capture already running there?") from e
            watch, loop, total, begin = interface.startswith("1-"), 0, 0, time.monotonic()
            t0, alive, first = begin, begin, True
            for ts, data, origlen in reader:
                if self.stopping.is_set():
                    return
                now = time.monotonic()
                if first:  # it only really runs with the first packet
                    first, self.running = False, True
                    if self._check_due is None and interface == self.interface:
                        self._check_due = time.time() + CHECK_AFTER_START
                    self.log.info("capture running on %s", interface)
                    self._state(ref("fb.running_fallback" if interface != self.interface else "fb.running", iface=interface))
                if limit and now - begin > limit:
                    return
                if now - alive > 240:
                    alive = now
                    threading.Thread(target=self._keepalive, daemon=True).start()
                if watch:
                    # On the LAN interface the capture could capture its own stream and build up. Only the stream counts:
                    # from the box to us. Downloads of this machine from the internet are normal traffic.
                    total += origlen
                    if (data[12:14] == b"\x08\x00" and data[26:30] == box and data[30:34] in own
                            and data[34:36] in (b"\x00\x50", b"\x01\xbb")):
                        loop += origlen
                        if loop > 5e6 and loop > total * .5 and now - t0 < 10:
                            raise Feedback()
                    if now - t0 > 10:
                        loop, total, t0 = 0, 0, now
                engine.live_packet(ts, data, origlen, reader.linktype)

    def _box_ip(self):
        try:
            return socket.inet_aton(socket.gethostbyname(bare_host(self.client.host)))
        except OSError:
            return b"\0\0\0\0"  # unknown: then no feedback detection rather than a false one

    def _keepalive(self):
        try:
            self.client.keepalive()
        except OSError as e:
            self.log.debug("extending the session: %s", e)

    def stop(self):
        super().stop()
        if self.active:  # tell the box, otherwise it keeps the interface occupied
            t = threading.Thread(target=self._stop_quietly, daemon=True)
            t.start()
            t.join(5)
        try:
            self.stream.fp.raw._sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass

    def _stop_quietly(self):
        try:
            self.client.stop_capture(self.active)
        except Exception as e:
            self.log.debug("ending the capture: %s", e)

    def block_device(self, dev, on):
        state = self.client.call(FILTER, "GetWANAccessByIP", NewIPv4Address=dev["ip4"])
        if on and state.get("NewDisallow") == "1":
            raise FritzError("the device is already blocked there")
        self.client.call(FILTER, "DisallowWANAccessByIP", NewIPv4Address=dev["ip4"], NewDisallow=int(on))
