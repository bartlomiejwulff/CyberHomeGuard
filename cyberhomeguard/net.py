"""Where the router is, without assuming one particular home network."""
import ipaddress
import socket
import struct


def gateways():
    """Default gateways of this computer (IPv4), normally the FRITZ!Box."""
    out = []
    try:
        with open("/proc/net/route") as f:
            for line in f.read().splitlines()[1:]:
                p = line.split()
                if len(p) > 3 and p[1] == "00000000" and p[2] != "00000000" and int(p[3], 16) & 2:
                    ip = socket.inet_ntoa(struct.pack("<I", int(p[2], 16)))
                    if ip not in out:
                        out.append(ip)
    except (OSError, ValueError):
        pass
    return out


def default_router():
    """Suggestion for the address of the FRITZ!Box: the default gateway, otherwise the name every FRITZ!Box answers to."""
    g = gateways()
    return g[0] if g else "fritz.box"


def bare_host(host):
    """Only the name or address from what may be given as "http://fritz.box:80/"."""
    host = (host or "").strip()
    if "://" in host:
        host = host.split("://", 1)[1].split("/")[0]
    if host.startswith("["):  # [IPv6]:port
        return host[1:].split("]")[0]
    return host.split(":")[0] if host.count(":") == 1 else host


def addresses(host):
    """IP addresses of a host given by address or name ("fritz.box"); empty if it cannot be resolved."""
    host = (host or "").strip().strip("[]")
    if not host:
        return set()
    try:
        return {str(ipaddress.ip_address(host))}
    except ValueError:
        pass
    try:
        return {i[4][0] for i in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError):
        return set()


def source_ip(host):
    """Own IPv4 address used to reach a host, or None. With Docker or a VPN a computer has several; the FRITZ!Box can
    only reach this one. Connecting a UDP socket sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((bare_host(host), 9))
            ip = s.getsockname()[0]
    except (OSError, UnicodeError):
        return None
    return None if ip.startswith(("127.", "0.")) else ip


def router_ips(cfg):
    """All addresses under which the router may appear: the gateways and the FRITZ!Box from the configuration."""
    host = ((cfg.get("module") or {}).get("fritzbox") or {}).get("host", "")
    return set(gateways()) | addresses(bare_host(host))
