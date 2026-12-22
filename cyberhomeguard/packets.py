"""Reads a pcap stream and dissects packets. Headers only, no content.

Deliberately without scapy/dpkt: no dependencies and fast enough for a DSL line.
"""
import struct

DLT_NULL, DLT_ETHERNET, DLT_RAW, DLT_SLL = 0, 1, 101, 113
TCP, UDP = 6, 17

# magic -> (byte order, divisor for fractions of a second, length of the packet header)
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6, 16),
    b"\xa1\xb2\xc3\xd4": (">", 1e6, 16),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9, 16),
    b"\xa1\xb2\x3c\x4d": (">", 1e9, 16),
    # "modified pcap" (Kuznetzov) with 8 extra bytes per packet; some FRITZ!Boxes deliver this
    b"\x34\xcd\xb2\xa1": ("<", 1e6, 24),
    b"\xa1\xb2\xcd\x34": (">", 1e6, 24),
}


class PcapError(Exception):
    pass


class PcapReader:
    """Reads pcap from a read(n) function and yields (time, bytes, original length)."""

    def __init__(self, read, chunk=65536):
        self._read, self._chunk, self._buf, self._pos = read, chunk, b"", 0
        head = self._need(24)
        if head is None:
            raise PcapError("no data received")
        if head[:4] not in _MAGIC:
            raise PcapError(f"not a pcap stream (starts with {head[:16]!r})")
        self.order, self.div, self.hlen = _MAGIC[head[:4]]
        self.linktype = struct.unpack(self.order + "I", head[20:24])[0] & 0x0FFFFFFF

    def _need(self, n):
        while len(self._buf) - self._pos < n:
            data = self._read(self._chunk)
            if not data:
                return None
            self._buf = self._buf[self._pos:] + data
            self._pos = 0
        out = self._buf[self._pos:self._pos + n]
        self._pos += n
        return out

    def __iter__(self):
        rec = struct.Struct(self.order + "IIII")
        while True:
            head = self._need(self.hlen)
            if head is None:
                return
            sec, frac, caplen, origlen = rec.unpack_from(head)
            if caplen > 262144:
                raise PcapError(f"implausible packet length {caplen}, stream broken")
            data = self._need(caplen)
            if data is None:
                return
            yield sec + frac / self.div, data, origlen


def ttl(linktype, data):
    """TTL (IPv4) or hop limit (IPv6) of a packet, or None."""
    try:
        off = {DLT_SLL: 16, DLT_RAW: 0, 12: 0, 14: 0, 228: 0, 229: 0, DLT_NULL: 4}.get(linktype)
        if linktype == DLT_ETHERNET:
            off, etype = 14, data[12] << 8 | data[13]
            while etype in (0x8100, 0x88A8):
                etype, off = data[off + 2] << 8 | data[off + 3], off + 4
            if etype == 0x8864:
                off += 8
        if off is None:
            return None
        return data[off + 8] if data[off] >> 4 == 4 else data[off + 7]
    except IndexError:
        return None


def parse(linktype, data):
    """Returns (src, dst, proto, sport, dport, tcp_flags, payload_start, payload_end, smac) or None."""
    smac = None
    try:
        if linktype == DLT_ETHERNET:
            smac = data[6:12]
            off, etype = 14, data[12] << 8 | data[13]
            while etype in (0x8100, 0x88A8):
                etype = data[off + 2] << 8 | data[off + 3]
                off += 4
            if etype == 0x8864:  # PPPoE
                ppp = data[off + 6] << 8 | data[off + 7]
                etype = {0x0021: 0x0800, 0x0057: 0x86DD}.get(ppp, 0)
                off += 8
            if etype not in (0x0800, 0x86DD):
                return None
        elif linktype == DLT_SLL:
            off = 16
        elif linktype in (DLT_RAW, 12, 14, 228, 229):
            off = 0
        elif linktype == DLT_NULL:
            off = 4
        else:
            return None

        ver = data[off] >> 4
        if ver == 4:
            ihl = (data[off] & 15) * 4
            total = data[off + 2] << 8 | data[off + 3]
            if ihl < 20 or (data[off + 6] & 0x1F) or data[off + 7]:
                return None  # follow-up fragment without ports
            proto = data[off + 9]
            src, dst = data[off + 12:off + 16], data[off + 16:off + 20]
            end = off + total if total else len(data)
            off += ihl
        elif ver == 6:
            plen, proto = data[off + 4] << 8 | data[off + 5], data[off + 6]
            src, dst = data[off + 8:off + 24], data[off + 24:off + 40]
            end = off + 40 + plen if plen else len(data)
            off += 40
            while proto in (0, 43, 60):  # extension headers
                proto, off = data[off], off + (data[off + 1] + 1) * 8
            if proto == 44:
                if (data[off + 2] << 8 | data[off + 3]) & 0xFFF8:
                    return None
                proto, off = data[off], off + 8
        else:
            return None
        if len(dst) != (4 if ver == 4 else 16):
            return None

        if proto == TCP:
            sport, dport = data[off] << 8 | data[off + 1], data[off + 2] << 8 | data[off + 3]
            # sequence number piggybacked in the upper bits so the tuple stays small
            flags = data[off + 13] | int.from_bytes(data[off + 4:off + 8], "big") << 8
            off += (data[off + 12] >> 4) * 4
        elif proto == UDP:
            sport, dport = data[off] << 8 | data[off + 1], data[off + 2] << 8 | data[off + 3]
            flags, off = 0, off + 8
        else:
            sport = dport = flags = 0
        return src, dst, proto, sport, dport, flags, off, min(end, len(data)), smac
    except IndexError:
        return None


# ---------------------------------------------------------------- DNS

def _dns_name(msg, pos, depth=0):
    labels, end, total = [], None, 0
    while True:
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = (n & 0x3F) << 8 | msg[pos + 1]
            depth += 1
            if depth > 20:
                raise ValueError("DNS-Kompressionsschleife")
            continue
        if n & 0xC0:
            raise ValueError("invalid DNS label")
        label = msg[pos + 1:pos + 1 + n]
        if len(label) < n:
            raise IndexError
        labels.append(label.decode("ascii", "replace"))
        total += n + 1
        if total > 255:
            raise ValueError("DNS name too long")
        pos += n + 1
    return ".".join(labels).lower(), end if end is not None else pos


def parse_dns(msg):
    """Returns dict(id, response, rcode, name, qtype, ips, qend) or None. Tolerates truncated answers."""
    try:
        mid, flags, qd, an = struct.unpack_from(">HHHH", msg)
        if qd != 1:
            return None
        name, pos = _dns_name(msg, 12)
        qtype = msg[pos] << 8 | msg[pos + 1]
        pos += 4
    except (IndexError, ValueError, struct.error):
        return None
    out = {"id": mid, "response": bool(flags & 0x8000), "rcode": flags & 15,
           "name": name, "qtype": qtype, "ips": [], "qend": pos}
    try:
        for _ in range(an if out["response"] else 0):
            _, pos = _dns_name(msg, pos)
            rtype, _, _, rdlen = struct.unpack_from(">HHIH", msg, pos)
            pos += 10
            rdata = msg[pos:pos + rdlen]
            if (rtype == 1 and len(rdata) == 4) or (rtype == 28 and len(rdata) == 16):
                out["ips"].append(bytes(rdata))
            pos += rdlen
    except (IndexError, ValueError, struct.error):
        pass
    return out


# ---------------------------------------------------------------- TLS / HTTP

INCOMPLETE = object()


def tls_sni(buf):
    """Server name from a ClientHello. INCOMPLETE if data is still missing, otherwise str or None."""
    if len(buf) < 6:
        return INCOMPLETE if buf[:1] == b"\x16" else None
    if buf[0] != 0x16 or buf[1] != 3 or buf[5] != 1:
        return None
    try:
        hs, pos, whole = b"", 0, True  # the handshake can span several records
        while pos + 5 <= len(buf) and buf[pos] == 0x16:
            rlen = buf[pos + 3] << 8 | buf[pos + 4]
            hs += buf[pos + 5:pos + 5 + rlen]
            whole = len(buf) >= pos + 5 + rlen
            pos += 5 + rlen
        need = 4 + int.from_bytes(hs[1:4], "big")
        whole = whole and len(hs) >= need
        p = 4 + 2 + 32
        p += 1 + hs[p]
        p += 2 + (hs[p] << 8 | hs[p + 1])
        p += 1 + hs[p]
        end = p + 2 + (hs[p] << 8 | hs[p + 1])
        p += 2
        while p + 4 <= end:
            etype, elen = hs[p] << 8 | hs[p + 1], hs[p + 2] << 8 | hs[p + 3]
            if etype == 0:
                n = hs[p + 7] << 8 | hs[p + 8]
                name = hs[p + 9:p + 9 + n]
                return INCOMPLETE if len(name) < n else clean_host(name)
            p += 4 + elen
        return None
    except IndexError:
        return None if len(buf) > 16384 else INCOMPLETE


def http_host(buf):
    if buf[:4] not in (b"GET ", b"POST", b"HEAD", b"PUT "):
        return None
    i = buf.lower().find(b"\r\nhost:")
    if i < 0:
        return None
    return clean_host(buf[i + 7:].split(b"\r\n", 1)[0].strip().split(b":")[0])


_OK = set(b"abcdefghijklmnopqrstuvwxyz0123456789-._")


def clean_host(raw):
    """Names come from foreign devices: only let valid host names through."""
    raw = raw.lower().rstrip(b".")
    if not raw or len(raw) > 253 or not set(raw) <= _OK:
        return None
    return raw.decode("ascii")
