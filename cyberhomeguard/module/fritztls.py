"""HTTPS to the FRITZ!Box. Its certificate is normally self-signed, so no authority vouches for it. Instead
CyberHomeGuard remembers the certificate at the first contact and from then on accepts only that one, like SSH
does with host keys."""
import functools
import hashlib
import http.client
import json
import os
import ssl
import threading
import urllib.error
import urllib.request

FILE = "fritzbox-cert.json"
_lock = threading.Lock()


class FritzError(Exception):
    pass


class CertChanged(FritzError, OSError):
    """An OSError as well: whoever expects the box to be unreachable handles this too."""

    def __init__(self, where):
        super().__init__(f"the certificate of the FRITZ!Box ({where}) has changed. If that is expected, confirm it "
                         "in the web interface: System > Settings > FRITZ!Box")


class Pins:
    """The remembered certificates as SHA-256 fingerprints per address. A file in the data directory, because the
    service, the web interface and the commands all need it."""

    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, FILE)

    def _read(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return {"trusted": dict(d["trusted"]), "changed": dict(d["changed"])}
        except FileNotFoundError:
            return {"trusted": {}, "changed": {}}
        except (ValueError, KeyError, TypeError) as e:  # never start trusting anew because of a broken file
            raise FritzError(f"{self.path} is not readable") from e

    def _write(self, d):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path + ".new", "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1)
        os.replace(self.path + ".new", self.path)

    def check(self, host, port, fingerprint):
        """Remembers the first certificate of an address; CertChanged for any other one later."""
        where = f"{host}:{port}"
        with _lock:
            d = self._read()
            old = d["trusted"].get(where)
            # web interface and TR-064 are two ports of the same box: what is trusted on one is fine on the other
            known = fingerprint in {fp for w, fp in d["trusted"].items() if w.rpartition(":")[0] == host}
            if old is None or known:
                if old != fingerprint or where in d["changed"]:
                    d["trusted"][where] = fingerprint
                    d["changed"].pop(where, None)
                    self._write(d)
                return
            if d["changed"].get(where) != fingerprint:
                d["changed"][where] = fingerprint
                self._write(d)
        raise CertChanged(where)

    def changed(self):
        """[{where, old, new}]: certificates waiting for a confirmation."""
        with _lock:
            d = self._read()
        return [{"where": w, "old": d["trusted"].get(w, ""), "new": fp} for w, fp in sorted(d["changed"].items())]

    def accept(self, where, fingerprint):
        """Trusts exactly the certificate the user has seen; False if it is a different one by now."""
        with _lock:
            d = self._read()
            if not fingerprint or d["changed"].get(where) != fingerprint:
                return False
            d["trusted"][where] = d["changed"].pop(where)
            self._write(d)
            return True


class Connection(http.client.HTTPSConnection):
    """Checks the certificate before the first byte of a request is sent."""

    def __init__(self, host, pins, **kw):
        super().__init__(host, context=_context(), **kw)
        self.pins = pins

    def connect(self):
        super().connect()
        try:
            self.pins.check(self.host, self.port, hashlib.sha256(self.sock.getpeercert(True)).hexdigest())
        except Exception:
            self.close()
            raise


def _context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # Pins.check() takes the place of this
    return ctx


class Handler(urllib.request.HTTPSHandler):
    def __init__(self, pins):
        super().__init__()
        self.pins = pins

    def https_open(self, req):
        try:
            return self.do_open(functools.partial(Connection, pins=self.pins), req)
        except urllib.error.URLError as e:
            if isinstance(e.reason, CertChanged):
                raise e.reason from None
            raise
