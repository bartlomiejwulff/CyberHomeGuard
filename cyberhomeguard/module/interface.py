"""Capture on a local network card, e.g. on the mirror port of a switch (needs CAP_NET_RAW)."""
import socket
import time

from ..i18n import ref
from ..packets import DLT_ETHERNET
from . import Module


class Interface(Module):
    title = "Network card"

    def run(self):
        dev = self.cfg["device"]
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3)) as s:
            s.bind((dev, 0))
            s.setsockopt(263, 1, _promisc(dev))  # SOL_PACKET, PACKET_ADD_MEMBERSHIP
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            s.settimeout(1)
            self.ready, self.status = True, ref("iface.listening", dev=dev)
            while not self.stopping.is_set():
                try:
                    data = s.recv(65535)
                except TimeoutError:
                    continue
                self.app.engine.live_packet(time.time(), data, len(data), DLT_ETHERNET)


def _promisc(dev):
    import struct
    return struct.pack("IHH8s", socket.if_nametoindex(dev), 1, 0, b"")
