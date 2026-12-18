"""Server name from QUIC connections (HTTP/3), e.g. YouTube.

The first packet is encrypted, but according to RFC 9001 its key is public.
So this only reveals the same name that TLS over TCP sends openly; content stays locked.
"""
import hashlib
import hmac
import struct
from functools import lru_cache

from .packets import INCOMPLETE, tls_sni

_VERSIONS = {  # Version: (Salt, Label-Vorsilbe, Typbits des Initial-Pakets)
    1: (bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), b"quic ", 0),
    0x6B3343CF: (bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), b"quicv2 ", 1),
}


# ---------------------------------------------------------------- AES-128 (encryption only)

def _tables():
    sbox, p, q = [0] * 256, 1, 1
    while True:
        p = p ^ (p << 1) & 255 ^ (0x1B if p & 128 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 255
        if q & 128:
            q ^= 9
        x = q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)
        sbox[p] = (x ^ 0x63) & 255
        if p == 1:
            break
    sbox[0] = 0x63
    t0 = []
    for s in sbox:
        s2 = s << 1 ^ (0x11B if s & 128 else 0)
        t0.append(s2 << 24 | s << 16 | s << 8 | (s2 ^ s))
    ror = lambda t, n: [(x >> n | x << 32 - n) & 0xFFFFFFFF for x in t]
    return sbox, t0, ror(t0, 8), ror(t0, 16), ror(t0, 24)


S, T0, T1, T2, T3 = _tables()


def expand(key):
    w, rcon = list(struct.unpack(">4I", key)), 1
    for i in range(4, 44):
        t = w[-1]
        if i % 4 == 0:
            t = (t << 8 | t >> 24) & 0xFFFFFFFF
            t = S[t >> 24] << 24 | S[t >> 16 & 255] << 16 | S[t >> 8 & 255] << 8 | S[t & 255]
            t ^= rcon << 24
            rcon = rcon << 1 ^ (0x11B if rcon & 128 else 0)
        w.append(w[i - 4] ^ t)
    return w


def encrypt_block(w, block):
    a, b, c, d = (x ^ k for x, k in zip(struct.unpack(">4I", block), w))
    for i in range(4, 40, 4):
        a, b, c, d = (
            T0[a >> 24] ^ T1[b >> 16 & 255] ^ T2[c >> 8 & 255] ^ T3[d & 255] ^ w[i],
            T0[b >> 24] ^ T1[c >> 16 & 255] ^ T2[d >> 8 & 255] ^ T3[a & 255] ^ w[i + 1],
            T0[c >> 24] ^ T1[d >> 16 & 255] ^ T2[a >> 8 & 255] ^ T3[b & 255] ^ w[i + 2],
            T0[d >> 24] ^ T1[a >> 16 & 255] ^ T2[b >> 8 & 255] ^ T3[c & 255] ^ w[i + 3])
    last = lambda p, q, r, s, k: (S[p >> 24] << 24 | S[q >> 16 & 255] << 16 | S[r >> 8 & 255] << 8 | S[s & 255]) ^ k
    return struct.pack(">4I", last(a, b, c, d, w[40]), last(b, c, d, a, w[41]), last(c, d, a, b, w[42]),
                       last(d, a, b, c, w[43]))


def ctr(w, nonce, data):
    """AES-GCM without the tag check: corrupted packets at most yield no readable name."""
    stream = b"".join(encrypt_block(w, nonce + struct.pack(">I", i + 2)) for i in range((len(data) + 15) // 16))
    return bytes(a ^ b for a, b in zip(data, stream))


# ---------------------------------------------------------------- QUIC

def _label(secret, label, n):
    label = b"tls13 " + label
    info = struct.pack(">HB", n, len(label)) + label + b"\0\1"
    return hmac.new(secret, info, hashlib.sha256).digest()[:n]


@lru_cache(512)
def keys(version, dcid):
    salt, pre, _ = _VERSIONS[version]
    initial = hmac.new(salt, dcid, hashlib.sha256).digest()
    client = _label(initial, b"client in", 32)
    return expand(_label(client, pre + b"key", 16)), _label(client, pre + b"iv", 12), expand(_label(client, pre + b"hp", 16))


def _varint(b, p):
    n = 1 << (b[p] >> 6)
    if p + n > len(b):
        raise IndexError
    return int.from_bytes(b[p:p + n], "big") & (1 << 8 * n - 2) - 1, p + n


def crypto_frames(pkt):
    """{offset: data} from an Initial packet of the client, None for anything else."""
    try:
        if pkt[0] & 0xC0 != 0xC0:
            return None
        version = int.from_bytes(pkt[1:5], "big")
        if version not in _VERSIONS or pkt[0] >> 4 & 3 != _VERSIONS[version][2]:
            return None
        n = pkt[5]
        dcid = bytes(pkt[6:6 + n])
        p = 6 + n
        p += 1 + pkt[p]
        tlen, p = _varint(pkt, p)
        length, p = _varint(pkt, p + tlen)
        key, iv, hp = keys(version, dcid)
        mask = encrypt_block(hp, bytes(pkt[p + 4:p + 20]))
        pnlen = ((pkt[0] ^ mask[0] & 15) & 3) + 1
        pn = int.from_bytes(bytes(a ^ b for a, b in zip(pkt[p:p + pnlen], mask[1:])), "big")
        nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
        plain = ctr(key, nonce, bytes(pkt[p + pnlen:p + length - 16]))
    except (IndexError, struct.error, OverflowError):
        return None
    out, p = {}, 0
    try:
        while p < len(plain):
            kind = plain[p]
            p += 1
            if kind in (0, 1):  # PADDING, PING
                continue
            if kind == 6:
                off, p = _varint(plain, p)
                n, p = _varint(plain, p)
                out[off] = plain[p:p + n]
                p += n
            elif kind in (2, 3):  # ACK
                _, p = _varint(plain, p)
                _, p = _varint(plain, p)
                cnt, p = _varint(plain, p)
                for _ in range(1 + 2 * cnt + (3 if kind == 3 else 0)):
                    _, p = _varint(plain, p)
            else:
                break
    except IndexError:
        pass
    return out


def sni(frags):
    """Name from collected pieces; browsers deliberately scatter them across several packets."""
    buf = b""
    for off in sorted(frags):
        if off > len(buf):
            return INCOMPLETE
        buf += frags[off][len(buf) - off:]
    if not buf:
        return INCOMPLETE
    if buf[0] != 1:
        return None
    return tls_sni(b"\x16\x03\x01" + struct.pack(">H", min(len(buf), 65535)) + buf)
