"""Looks into content while it is unencrypted, and into the handshake for TLS.

Principles: only for selected device categories, only in memory. What is passed on are findings like
"MQTT with a password in clear text", never the password, no payload.

There is only a verdict if the start of the connection is complete (checked via the TCP sequence numbers).
Lost packets thus lead to "don't know" instead of false alarms.

Findings that need words are labels: "~key|arg|arg", translated as label.<key> (see i18n.label).
"""
import hashlib
import re
import time
import urllib.parse

from .packets import TCP, clean_host

LIMIT = 16384
METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
PASSWORD = re.compile(rb"""(?i)(?:^|[&?\s"'{,;])(?:pass|passwd|password|passwort|pwd)["']?\s*[=:]\s*["']?[^&"'\s,}]{3,}""")
MAIL = re.compile(rb"[A-Za-z0-9._+-]{2,}@[A-Za-z0-9-]+\.[A-Za-z]{2,}")
PLACE = re.compile(rb"""(?i)(?:lat|latitude|lng|lon|longitude)["']?\s*[=:]\s*["']?-?\d{1,3}\.\d{3,}""")
SERIAL = re.compile(rb"""(?i)(?:^|[&?\s"'{,;])(?:serial|serialnumber|sn|imei|duid|deviceid|device_id|psid|gaid|tifa)["']?\s*[=:]\s*["']?[\w-]{6,}""")
WIFI = re.compile(rb"""(?i)(?:^|[&?\s"'{,;])b?ssid["']?\s*[=:]\s*["']?[^&"'\s,}]{2,}""")
FIRMWARE = re.compile(r"(?i)\.(bin|fw|img|ota|upd|msd|hex|swu)$")
EVIL = [
    (b"mining.subscribe", "~mining"), (b"mining.authorize", "~mining"), (b"eth_submitLogin", "~mining"),
    (b"/bin/busybox", "~iot_worm"), (b"${jndi:", "~log4shell"),
    (b"cd+/tmp", "~shell_injection"), (b"cd /tmp;", "~shell_injection"),
    (b"cd%20/tmp", "~shell_injection"), (b"chmod+777", "~shell_injection"),
    (b"chmod 777 ", "~shell_injection"), (b";wget http", "~shell_injection"),
    (b"wget+http", "~shell_injection"), (b"/GponForm/diag_Form", "~router_attack"),
    (b"/setup.cgi?next_file=netgear.cfg", "~router_attack"),
]
ADB, SOCKS, PLAIN_JSON, PLAIN_UNKNOWN, BINARY = "~adb", "~socks", "~plain_json", "~plain_unknown", "~binary"
VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


def tidy(raw, limit=100):
    """Text from foreign devices: printable, one line, short."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    return " ".join("".join(c if c.isprintable() else " " for c in raw).split())[:limit]


def mask(text):
    """Removes IDs from paths and topics, so patterns remain and no identifiers are stored."""
    parts = re.split(r"([/.:_-])", text)
    return "".join("*" if len(p) > 20 or len(re.findall(r"\d", p)) >= 4 or re.fullmatch(r"(?i)[0-9a-f]{8,}", p) else p
                   for p in parts)


# ---------------------------------------------------------------- TLS

def _u16(b, p):
    return b[p] << 8 | b[p + 1]


def _grease(v):
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 255


def handshakes(buf):
    """[(type, data)] from TLS records; stops at the first incomplete or encrypted part."""
    hs, p = b"", 0
    while p + 5 <= len(buf) and buf[p] == 0x16:
        n = _u16(buf, p + 3)
        hs += buf[p + 5:p + 5 + n]
        p += 5 + n
    out, p = [], 0
    while p + 4 <= len(hs):
        n = int.from_bytes(hs[p + 1:p + 4], "big")
        if p + 4 + n > len(hs):
            break
        out.append((hs[p], hs[p + 4:p + 4 + n]))
        p += 4 + n
    return out


def client_hello(b):
    """Traits of the software that opens the connection, including the JA4 fingerprint."""
    version, p = _u16(b, 0), 34
    p += 1 + b[p]
    n = _u16(b, p)
    ciphers = [c for c in (_u16(b, i) for i in range(p + 2, p + 2 + n, 2)) if not _grease(c)]
    p += 2 + n
    p += 1 + b[p]
    exts, alpn, sigs = [], "", []
    if p + 2 <= len(b):
        end = p + 2 + _u16(b, p)
        p += 2
        while p + 4 <= end:
            t, n = _u16(b, p), _u16(b, p + 2)
            d = b[p + 4:p + 4 + n]
            p += 4 + n
            if _grease(t):
                continue
            exts.append(t)
            if t == 43:
                version = max([v for v in (_u16(d, i) for i in range(1, 1 + d[0], 2)) if not _grease(v)] or [version])
            elif t == 16 and len(d) > 3:
                alpn = d[3:3 + d[2]].decode("latin-1")
            elif t == 13:
                sigs = [_u16(d, i) for i in range(2, 2 + _u16(d, 0), 2)]
    sha = lambda s: hashlib.sha256(s.encode()).hexdigest()[:12] if s else "0" * 12
    hexes = lambda vals: ",".join(f"{v:04x}" for v in vals)
    ends = alpn[0] + alpn[-1] if alpn and (alpn[0] + alpn[-1]).isalnum() else "00"
    ver = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(version, "00")
    rest = hexes(sorted(e for e in exts if e not in (0, 16)))
    ja4 = (f"t{ver}{'d' if 0 in exts else 'i'}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{ends}_"
           f"{sha(hexes(sorted(ciphers)))}_{sha(rest + ('_' + hexes(sigs) if sigs else ''))}")
    return {"ja4": ja4, "sni": 0 in exts, "ech": 0xFE0D in exts}


def server_version(b):
    version, p = _u16(b, 0), 34
    p += 1 + b[p]
    p += 3
    if p + 2 <= len(b):
        end = p + 2 + _u16(b, p)
        p += 2
        while p + 4 <= end:
            t, n = _u16(b, p), _u16(b, p + 2)
            if t == 43 and n == 2:
                version = _u16(b, p + 4)
            p += 4 + n
    return version


def _der(b, p):
    """One DER element: (tag, start of content, end)."""
    tag, n = b[p], b[p + 1]
    p += 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 3:
            raise ValueError("DER length")
        n = int.from_bytes(b[p:p + k], "big")
        p += k
    if p + n > len(b):
        raise IndexError
    return tag, p, p + n


def certificate(cert):
    """Issuer, subject, expiry of an X.509 certificate. Only the essentials, the signature is not checked."""
    _, p, _ = _der(cert, 0)
    _, p, _ = _der(cert, p)
    tag, a, e = _der(cert, p)
    if tag == 0xA0:
        p = e
    _, _, p = _der(cert, p)  # serial number
    _, _, p = _der(cert, p)  # signature algorithm
    _, ia, ie = _der(cert, p)
    _, va, ve = _der(cert, ie)
    _, sa, se = _der(cert, ve)
    _, _, q = _der(cert, va)
    tag, ta, te = _der(cert, q)
    text = cert[ta:te].decode("ascii")
    year = int(text[:4]) if tag == 0x18 else (lambda y: y + (1900 if y >= 50 else 2000))(int(text[:2]))
    rest = text[4:] if tag == 0x18 else text[2:]
    expires = time.mktime((year, int(rest[:2]), int(rest[2:4]), 12, 0, 0, 0, 0, -1)) if year < 2100 else float("inf")

    def label(p, end):
        best = {}
        while p < end:
            _, s, p = _der(cert, p)
            _, s, _ = _der(cert, s)
            _, o, oe = _der(cert, s)
            _, v, ve = _der(cert, oe)
            best[cert[o:oe]] = tidy(cert[v:ve], 60)
        return best.get(b"\x55\x04\x0a") or best.get(b"\x55\x04\x03") or "~unknown"
    return {"issuer": label(ia, ie), "self_signed": cert[ia:ie] == cert[sa:se], "expires": expires}


# ---------------------------------------------------------------- recognising protocols

def mqtt_connect(b):
    """MQTT CONNECT: (password set?, client id) or None."""
    try:
        if b[0] != 0x10:
            return None
        p = 1
        while b[p] & 0x80:
            p += 1
        p += 1
        n = _u16(b, p)
        if b[p + 2:p + 2 + n] not in (b"MQTT", b"MQIsdp"):
            return None
        p += 2 + n
        return bool(b[p + 1] & 0x40)
    except IndexError:
        return None


def recognise(out, inn):
    """Protocol from the first bytes of both sides. None = not enough data yet."""
    if out:
        if out[0] == 0x16 and (len(out) < 2 or out[1] == 3):
            return "TLS"
        if out[:2] == b"\x80" or len(out) > 4 and out[0] & 0x80 and out[2] == 1 and out[3] in (0, 3):
            return "TLS"  # ancient SSLv2 hello
        if out.startswith(METHODS):
            line = out.split(b"\r\n", 1)[0]
            return "RTSP" if b"rtsp://" in line.lower() or b" RTSP/" in line else "HTTP"
        if out.startswith((b"DESCRIBE ", b"SETUP ", b"ANNOUNCE ")):
            return "RTSP"
        if out[0] == 0x10 and mqtt_connect(out) is not None:
            return "MQTT"
        if out.startswith(b"SSH-"):
            return "SSH"
        if out.startswith(b"\x13BitTorrent protocol"):
            return "BitTorrent"
        if out.startswith(b"CNXN"):
            return ADB
        if out.startswith(b"\x00\x00\x55\xaa"):
            return "Tuya"
        if out[:2] in (b"\x05\x01", b"\x05\x02") and len(out) <= 4:
            return SOCKS
        if out[:5].upper() == b"USER " and b" :" not in out[:200]:
            return "POP3" if inn.startswith(b"+OK") else "FTP"
        if out[:5].upper() in (b"EHLO ", b"HELO "):
            return "SMTP"
        if out.startswith((b"NICK ", b"PASS ")) and b"\r\nUSER " in b"\r\n" + out:
            return "IRC"
        if out.lstrip().startswith(b"{") and (b"mining." in out or b'"jsonrpc"' in out or b'"method"' in out):
            return PLAIN_JSON
    if inn:
        if inn.startswith(b"SSH-"):
            return "SSH"
        if inn.startswith(b"220"):
            low = inn[:200].lower()
            if b"ftp" in low or out[:5].upper() == b"USER ":
                return "FTP"
            return "SMTP" if b"smtp" in low or out[:4].upper() in (b"EHLO", b"HELO") else None
        if inn.startswith(b"+OK"):
            return "POP3"
        if inn.startswith(b"* OK"):
            return "IMAP"
        if inn[0] == 0xFF and len(inn) > 1 and inn[1] >= 0xF0:
            return "Telnet"
    if len(out) >= 8:
        good = sum(32 <= c < 127 or c in (9, 10, 13) for c in out)
        return PLAIN_UNKNOWN if good > len(out) * .95 else BINARY
    return None


def udp_kind(b, port):
    if len(b) >= 20 and b[4:8] == b"\x21\x12\xa4\x42":
        return "~stun"
    if len(b) > 13 and b[0] in (20, 21, 22, 23) and b[1] == 0xFE:
        return "~dtls"
    if len(b) == 148 and b[:4] == b"\x01\0\0\0":
        return "~wireguard"
    if b.startswith(b"\x00\x00\x55\xaa"):
        return "Tuya"
    if port == 123 and len(b) >= 48:
        return "~ntp"
    return None


def traits(data, mac):
    """Which personal data is in the clear text? Only the kind, not the value."""
    data, found = urllib.parse.unquote_to_bytes(data[:LIMIT]), set()
    if mac:
        low, plain = data.lower(), mac.replace(":", "")
        if any(x.encode() in low for x in (mac, plain, mac.replace(":", "-"))):
            found.add("~mac_address")
    for pat, label in ((MAIL, "~email"), (PLACE, "~location"), (SERIAL, "~device_id"), (WIFI, "~wifi_name")):
        if pat.search(data):
            found.add(label)
    return found


EXPECTED = {443: {"TLS"}, 8443: {"TLS"}, 993: {"TLS"}, 995: {"TLS"}, 465: {"TLS"}, 8883: {"TLS"}, 80: {"HTTP"}}


class Stream:
    """Start of a connection, both directions. Findings are collected in self.notes as (kind, value)."""
    __slots__ = ("port", "mac", "inbound", "bufs", "isn", "late", "proto", "notes", "seen", "done", "n", "tls", "judged")

    def __init__(self, port, mac, inbound):
        self.port, self.mac, self.inbound = port, mac, inbound
        self.bufs, self.isn, self.late = [b"", b""], [None, None], [{}, {}]  # 0 = client, 1 = server
        self.proto, self.notes, self.seen, self.done, self.n, self.tls = None, [], set(), False, 0, 0
        self.judged = False

    def note(self, kind, value):
        if (kind, value) not in self.seen and len(self.seen) < 40:
            self.seen.add((kind, value))
            self.notes.append((kind, value))

    def udp(self, client, data):
        self.n += 1
        kind = udp_kind(data, self.port)
        if kind:
            self.note("protocol", kind)
        if kind or self.n > 5:
            self.done = True

    def tcp(self, client, flags, seq, data):
        side = 0 if client else 1
        if flags & 2:  # SYN: from here on the stream can be followed without gaps
            self.isn[side] = (seq + 1) & 0xFFFFFFFF
            return
        if not data:
            return
        self.n += 1
        if self.proto in ("HTTP", "RTSP") and client and data.startswith(METHODS) and self.n > 1 and self.bufs[0]:
            self._request(data)
        if self.isn[side] is None:
            self.done = self.done or self.n > 3 and self.proto is None
            return
        rel, buf = (seq - self.isn[side]) & 0xFFFFFFFF, self.bufs[side]
        if rel >= LIMIT or rel < len(buf):
            if self.n > 400 or self.proto not in ("HTTP", "RTSP") and self.n > 60:
                self.done = True
            return
        if rel > len(buf):
            if len(self.late[side]) < 12:
                self.late[side][rel] = data
            return
        buf += data
        while (nxt := self.late[side].pop(len(buf), None)) is not None:
            buf += nxt
        self.bufs[side] = buf[:LIMIT]
        self._look(client)

    def _look(self, client):
        out, inn = self.bufs
        if self.proto is None:
            self.proto = recognise(out, inn)
            if self.proto is None:
                return
            if self.proto != "TLS":
                self.note("protocol", f"~unencrypted|{self.proto}" if self.proto in (
                    "HTTP", "MQTT", "FTP", "SMTP", "POP3", "IMAP", "RTSP", "Telnet", "IRC") else self.proto)
        if not self.judged:
            self.judged = True
            want = EXPECTED.get(self.port)
            # TLS on port 80 is harmless; the other way round it is almost only malware or a home-made solution
            if want and self.proto not in want and self.proto != "TLS" and not self.inbound:
                self.note("wrong_protocol", f"~instead|{self.proto}|{next(iter(want))}")
            if self.proto in (SOCKS, "IRC", ADB):
                self.note("malware", f"~connection|{self.proto}")
        if self.proto == "TLS":
            return self._tls()
        for pat, label in EVIL:
            if pat in out:
                self.note("malware", label)
        if b'"method":"login"' in out.replace(b" ", b"") and b'"agent"' in out:
            self.note("malware", "~mining")
        if client:
            if self.proto in ("HTTP", "RTSP"):
                self._request(out)
            elif self.proto == "MQTT":
                if mqtt_connect(out):
                    self.note("password", "MQTT")
                self._traits(out)
            elif self.proto in ("FTP", "POP3") and re.search(rb"(?im)^PASS \S", out):
                self.note("password", self.proto)
            elif self.proto == "IMAP" and re.search(rb"(?i)^\S+ LOGIN \S+ \S", out):
                self.note("password", "IMAP")
            elif self.proto == "SMTP" and re.search(rb"(?im)^AUTH (PLAIN|LOGIN)", out):
                self.note("password", "SMTP")
            elif self.proto in (PLAIN_UNKNOWN, PLAIN_JSON):
                self._traits(out)
        if len(out) >= LIMIT and self.proto not in ("HTTP", "RTSP"):
            self.done = True

    def _traits(self, data):
        if not self.inbound:
            for t in sorted(traits(data, self.mac)):
                self.note("personal_data", t)

    def _request(self, data):
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        target = lines[0].split(b" ")[1] if lines[0].count(b" ") >= 1 else b""
        fields = {}
        for line in lines[1:]:
            k, _, v = line.partition(b":")
            fields[k.strip().lower()] = v.strip()
        if any(p in data for p, _ in EVIL):
            self.note("malware", next(label for p, label in EVIL if p in data))
        auth = fields.get(b"authorization", b"").lower()
        if auth.startswith(b"basic "):
            self.note("password", f"~login|{self.proto}")
        if PASSWORD.search(urllib.parse.unquote_to_bytes(target + b" " + body[:4096])):
            self.note("password", f"~form|{self.proto}")
        if self.inbound:
            return
        if agent := fields.get(b"user-agent"):
            self.note("software", mask_agent(tidy(agent)))
        path = tidy(target.split(b"?")[0].split(b"#")[0], 200)
        if path.startswith("http"):
            path = "/" + path.split("/", 3)[-1]
        if len(path) > 1:
            self.note("request", mask(path)[:80])
        if FIRMWARE.search(path):
            self.note("personal_data", "~firmware_plain")
        self._traits(target + b" " + head.partition(b"\r\n")[2] + b" " + body)

    def _tls(self):
        out, inn = self.bufs
        try:
            if not self.tls & 1:
                for kind, b in handshakes(out)[:1]:
                    if kind == 1:
                        c = client_hello(b)
                        self.tls |= 1
                        self.note("fingerprint", c["ja4"])
                        if not c["sni"] and not self.inbound:
                            self.note("tls", "~no_sni")
                        if c["ech"]:
                            self.note("tls", "~ech")
            for kind, b in handshakes(inn):
                if kind == 2 and not self.tls & 2:
                    v = server_version(b)
                    self.tls |= 2
                    self.note("protocol", f"~outdated|{VERSIONS.get(v, 'TLS')}" if v < 0x0303 else VERSIONS.get(v, "TLS"))
                    if v >= 0x0304:  # from here on everything is encrypted, including the certificate
                        self.tls |= 4
                elif kind == 11 and not self.tls & 4:
                    self.tls |= 4
                    n = int.from_bytes(b[3:6], "big")
                    c = certificate(b[6:6 + n])
                    self.note("certificate", c["issuer"])
                    if c["self_signed"]:
                        self.note("cert_problem", f"~self_signed|{c['issuer']}")
                    if c["expires"] < time.time():
                        self.note("cert_problem", "~expired|" + time.strftime("%Y-%m-%d", time.localtime(c["expires"])))
        except (IndexError, ValueError, OverflowError):
            self.done = True
        if self.tls == 7 or max(len(out), len(inn)) >= LIMIT:
            self.done = True


def mask_agent(text):
    """Keeps version numbers, but not serial numbers and long IDs."""
    return re.sub(r"(?i)\b(?=\w*\d)[0-9a-z]{12,}\b", "*", text)
