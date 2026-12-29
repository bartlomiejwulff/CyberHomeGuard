"""Moves everything from one installation to another, e.g. from a Raspberry Pi to Home Assistant.

The new installation asks the old one for its data, with the old one's password. Once the data is complete and checked,
the old one pauses, so that only one uses the FRITZ!Box; it keeps its data and can be switched on again. The new one
puts the database in place when it starts anew: while it is running, the file is in use.
"""
import json
import os
import shutil
import sqlite3
import tarfile
import threading
import time
import urllib.error
import urllib.request

from . import __version__, config
from .i18n import ref
from .module import secret
from .store import Store
from .updates import number

DB, READY, EVIDENCE = "cyberhomeguard.db", "transfer.db", "transfer-evidence"
VERSION_HEADER, RUN_HEADER = "X-CyberHomeGuard-Version", "X-CyberHomeGuard-Run"
# belongs to one installation, not to the data
NOT_MOVED = ("sessions", "setup_code", "moved", "fritztest", "update_latest", "update_mailed")


class TransferError(Exception):
    def __init__(self, key, **params):
        super().__init__(key)
        self.key, self.params = key, params


def settings(cfg):
    """What applies now, from the file and the web interface, in the form the web interface stores it."""
    out = {}
    for path, kind, *_ in (f for _, fields in config.EDITABLE for f in fields):
        parent, key = path.rsplit(".", 1)
        section = config.get_path(cfg, parent)
        if section is None or path == "web.address":  # the address of the old computer
            continue
        value = section.get(key, True if key == "enabled" else None)
        try:
            if kind == "secret":
                value = secret(section, key) or None
            if isinstance(value, list):
                value = ", ".join(value)
            if value is not None:
                out[path] = config.check_value(path, value)
        except (config.ConfigError, OSError):
            pass  # better without this one than not at all
    return out


# ---------------------------------------------------------------- the old installation

def pack(app, path):
    """Database with the settings, and the evidence files, as one file."""
    copy = path + ".db"
    try:
        src, dst = sqlite3.connect(app.store.path), sqlite3.connect(copy)
        try:
            os.chmod(copy, 0o600)
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE")
            dst.execute(f"DELETE FROM setting WHERE key IN ({','.join('?' * len(NOT_MOVED))})", NOT_MOVED)
            dst.execute("INSERT OR REPLACE INTO setting VALUES('config',?)", (json.dumps(settings(app.cfg)),))
            dst.commit()
        finally:
            src.close()
            dst.close()
        with open(path, "wb", opener=lambda p, f: os.open(p, f, 0o600)) as raw, \
                tarfile.open(fileobj=raw, mode="w:gz", compresslevel=1) as tar:
            tar.add(copy, DB)
            folder = os.path.join(app.data_dir, "evidence")
            for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
                try:
                    tar.add(os.path.join(folder, name), "evidence/" + name, recursive=False)
                except FileNotFoundError:
                    pass  # cleaned up in the meantime
    finally:
        _remove(copy)


# ---------------------------------------------------------------- the new installation

class Transfer:
    def __init__(self, app):
        self.app, self.lock = app, threading.Lock()
        self.state = {"running": False, "error": None}

    def start(self, address, password):
        with self.lock:
            if self.state["running"]:
                return
            self.state = {"running": True, "error": None}
        threading.Thread(target=self._run, args=(address, password), name="transfer", daemon=True).start()

    def _run(self, address, password):
        try:
            self.fetch(address, password)
        except TransferError as e:
            self.state = {"running": False, "error": ref(e.key, **e.params)}
        except Exception as e:  # disk full, connection lost, ...
            self.state = {"running": False, "error": ref("err.transfer_failed", error=str(e)[:200])}
        else:
            self.app.restart()  # "running" until then

    def _ask(self, base, path, password):
        body = json.dumps({"password": password}).encode()
        req = urllib.request.Request(base + path, body, {"X-CyberHomeGuard": "1", "Content-Type": "application/json"})
        try:  # in the home network, never through a system proxy; a large database takes the old computer a while
            return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=900)
        except urllib.error.HTTPError as e:
            key = {403: "err.transfer_password", 429: "err.too_many_tries", 409: "err.transfer_not_set_up",
                   401: "err.transfer_old", 404: "err.transfer_old"}.get(e.code)
            raise TransferError(key or "err.transfer_failed", **({} if key else {"error": f"HTTP {e.code}"})) from e
        except (urllib.error.URLError, OSError) as e:
            raise TransferError("err.transfer_unreachable", address=base) from e

    def fetch(self, address, password):
        folder = self.app.data_dir
        base = base_url(address)
        tmp, db, evidence = (os.path.join(folder, n) for n in ("transfer.tmp", "transfer-check.db", EVIDENCE))
        discard(folder)
        try:
            with self._ask(base, "/api/export", password) as r:
                if r.headers.get(RUN_HEADER) == self.app.run_id:
                    raise TransferError("err.transfer_self")
                version = r.headers.get(VERSION_HEADER)
                if not version:
                    raise TransferError("err.transfer_old")
                if number(version) > number(__version__):
                    raise TransferError("err.transfer_newer", v=version)
                with open(tmp, "wb", opener=lambda p, f: os.open(p, f, 0o600)) as f:
                    shutil.copyfileobj(r, f, 1 << 20)
                if os.path.getsize(tmp) != int(r.headers.get("Content-Length", -1)):
                    raise TransferError("err.transfer_failed", error="incomplete")
            unpack(tmp, db, evidence)
            check(db)
            with self._ask(base, "/api/handover", password) as r:
                r.read()
            os.replace(db, os.path.join(folder, READY))  # from here on it counts at the next start
        except BaseException:
            discard(folder)
            raise
        finally:
            for p in (tmp, db):
                _remove(p)


def base_url(address):
    """ "192.168.178.50" is enough; the port is 8090 unless given."""
    address = address.strip().rstrip("/")
    if "://" not in address:
        address = "http://" + address
    scheme, rest = address.split("://", 1)
    rest = rest.split("/")[0]
    if scheme not in ("http", "https") or not rest or any(c.isspace() for c in rest):
        raise TransferError("err.url_incomplete")
    if scheme == "http" and not rest.rsplit("]", 1)[-1].count(":"):
        rest += ":8090"
    return f"{scheme}://{rest}"


def unpack(path, db, evidence):
    with tarfile.open(path, "r|gz") as tar:
        for m in tar:
            name = os.path.basename(m.name)
            if not m.isfile() or not name or name.startswith("."):
                continue
            if m.name == DB:
                target = db
            elif m.name == "evidence/" + name:
                os.makedirs(evidence, mode=0o700, exist_ok=True)
                target = os.path.join(evidence, name)
            else:
                continue
            with open(target, "wb", opener=lambda p, f: os.open(p, f, 0o600)) as f:
                shutil.copyfileobj(tar.extractfile(m), f, 1 << 20)


def check(db):
    """A damaged file must not take the place of the working one."""
    try:
        con = sqlite3.connect(db)
        try:
            ok = con.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            ok = ok and con.execute("SELECT 1 FROM setting WHERE key='password'").fetchone()
        finally:
            con.close()
        if not ok:
            raise TransferError("err.transfer_failed", error="database")
        Store(db).db.close()  # brings the tables up to date, or fails here and not at the next start
    except sqlite3.Error as e:
        raise TransferError("err.transfer_failed", error=str(e)) from e


def discard(folder):
    for name in (READY, "transfer-check.db", "transfer.tmp"):
        for end in ("", "-wal", "-shm"):
            _remove(os.path.join(folder, name + end))
    shutil.rmtree(os.path.join(folder, EVIDENCE), ignore_errors=True)


def apply(folder):
    """Before the database is opened: puts transferred data in place. True if there was any."""
    ready, db = os.path.join(folder, READY), os.path.join(folder, DB)
    if not os.path.exists(ready):
        return False
    if os.path.isdir(os.path.join(folder, EVIDENCE)):
        shutil.rmtree(os.path.join(folder, "evidence"), ignore_errors=True)
        os.replace(os.path.join(folder, EVIDENCE), os.path.join(folder, "evidence"))
    for end in ("-wal", "-shm"):  # belong to the database that is replaced
        _remove(db + end)
    os.replace(ready, db)
    return True


def _remove(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def temp_name(folder):
    return os.path.join(folder, f"export-{int(time.time() * 1000)}.tmp")
