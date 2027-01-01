"""SQLite storage. Only targets, volumes and times are stored, never content."""
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS device(
  id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, mac TEXT, ip4 TEXT, name TEXT, hostname TEXT,
  category TEXT DEFAULT 'unknown', category_manual INTEGER DEFAULT 0, category_by TEXT,
  first_seen REAL, last_seen REAL, learn_until REAL,
  strict INTEGER DEFAULT 0, protected INTEGER DEFAULT 0, muted INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS addr(ip TEXT PRIMARY KEY, device_id INTEGER, last_seen REAL);
CREATE TABLE IF NOT EXISTS traffic(
  hour INTEGER, device_id INTEGER, up INTEGER DEFAULT 0, down INTEGER DEFAULT 0, conns INTEGER DEFAULT 0,
  remotes INTEGER DEFAULT 0, PRIMARY KEY(hour, device_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS target(
  day INTEGER, device_id INTEGER, host TEXT, up INTEGER DEFAULT 0, down INTEGER DEFAULT 0,
  conns INTEGER DEFAULT 0, dns INTEGER DEFAULT 0, blocked INTEGER DEFAULT 0,
  PRIMARY KEY(day, device_id, host)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS baseline(
  device_id INTEGER, domain TEXT, first_seen REAL, allowed INTEGER DEFAULT 1,
  PRIMARY KEY(device_id, domain)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alert(
  id INTEGER PRIMARY KEY, ts REAL, last_ts REAL, count INTEGER DEFAULT 1, rule TEXT, level TEXT,
  device_id INTEGER, domain TEXT, text TEXT, state TEXT, note TEXT DEFAULT '', mailed INTEGER DEFAULT 0,
  details TEXT DEFAULT '{}', incident INTEGER);
CREATE INDEX IF NOT EXISTS alert_ts ON alert(last_ts);
CREATE INDEX IF NOT EXISTS alert_incident ON alert(incident);
CREATE TABLE IF NOT EXISTS block(
  id INTEGER PRIMARY KEY, created REAL, until REAL, device_id INTEGER, domain TEXT, module TEXT,
  ip TEXT, origin TEXT, reason TEXT, state TEXT, error TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS insight(
  device_id INTEGER, host TEXT, kind TEXT, value TEXT, first_seen REAL, last_seen REAL, count INTEGER DEFAULT 1,
  PRIMARY KEY(device_id, host, kind, value)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rhythm(device_id INTEGER, domain TEXT, seconds REAL, last_seen REAL,
  PRIMARY KEY(device_id, domain)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS history(
  minute INTEGER, device_id INTEGER, host TEXT, remote TEXT, port INTEGER, proto INTEGER, dir TEXT,
  up INTEGER DEFAULT 0, down INTEGER DEFAULT 0, conns INTEGER DEFAULT 0, dns INTEGER DEFAULT 0,
  PRIMARY KEY(device_id, minute, host, remote, port, dir)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incident(id INTEGER PRIMARY KEY, note TEXT DEFAULT '', rating TEXT DEFAULT 'open', changed REAL);
CREATE TABLE IF NOT EXISTS evidence(device_id INTEGER, indicator TEXT, file TEXT, packets INTEGER, changed REAL,
  PRIMARY KEY(device_id, indicator)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocked_hit(day TEXT, device_id INTEGER, domain TEXT, n INTEGER, last REAL,
  PRIMARY KEY(day, device_id, domain)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS port(device_id INTEGER, proto INTEGER, port INTEGER, first_seen REAL, last_seen REAL,
  PRIMARY KEY(device_id, proto, port)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mute(device_id INTEGER, rule TEXT, PRIMARY KEY(device_id, rule)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS setting(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS audit(ts REAL, who TEXT, text TEXT);
"""
EVIDENCE_DAYS = 14


def local_day(ts):
    """Running number of the calendar day in local time."""
    return int((ts + time.localtime(ts).tm_gmtoff) // 86400)


def day_start(day):
    ts = day * 86400
    ts -= time.localtime(ts).tm_gmtoff
    return day * 86400 - time.localtime(ts).tm_gmtoff


class Store:
    def __init__(self, path):
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path, self.lock = path, threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        if path != ":memory:":
            os.chmod(path, 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        self.db.execute("UPDATE alert SET level='info' WHERE level='notice'")  # one level less since 0.9.3
        if "remotes" not in {r[1] for r in self.db.execute("PRAGMA table_info(traffic)")}:  # before 0.6
            self.db.execute("ALTER TABLE traffic ADD COLUMN remotes INTEGER DEFAULT 0")
        if "category_by" not in {r[1] for r in self.db.execute("PRAGMA table_info(device)")}:  # before 0.9.15
            self.db.execute("ALTER TABLE device ADD COLUMN category_by TEXT")
        self.x("UPDATE alert SET incident=id WHERE incident IS NULL")

    def q(self, sql, *a):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, a).fetchall()]

    def one(self, sql, *a):
        rows = self.q(sql, *a)
        return rows[0] if rows else None

    def x(self, sql, *a):
        with self.lock:
            return self.db.execute(sql, a).lastrowid

    def tx(self):
        return _Tx(self)

    def get(self, key, default=None):
        row = self.one("SELECT value FROM setting WHERE key=?", key)
        return json.loads(row["value"]) if row else default

    def set(self, key, value):
        self.x("INSERT INTO setting VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               key, json.dumps(value))

    def log(self, who, text):
        """who and text are i18n messages (see i18n.msg) or plain text."""
        self.x("INSERT INTO audit VALUES(?,?,?)", time.time(), who, text)

    def merge_device(self, old, new):
        """A device was first only known by its IP, now we know its MAC: merge the history."""
        with self.tx():
            self.x("INSERT INTO traffic(hour,device_id,up,down,conns,remotes) SELECT hour,?,up,down,conns,remotes "
                   "FROM traffic WHERE device_id=? ON CONFLICT(hour,device_id) DO UPDATE SET up=up+excluded.up, "
                   "down=down+excluded.down, conns=conns+excluded.conns, remotes=max(remotes,excluded.remotes)", new, old)
            self.x("INSERT INTO target SELECT day,?,host,up,down,conns,dns,blocked FROM target WHERE device_id=? "
                   "ON CONFLICT(day,device_id,host) DO UPDATE SET up=up+excluded.up, down=down+excluded.down, "
                   "conns=conns+excluded.conns, dns=dns+excluded.dns, blocked=blocked+excluded.blocked", new, old)
            self.x("INSERT OR IGNORE INTO baseline SELECT ?,domain,first_seen,allowed FROM baseline "
                   "WHERE device_id=?", new, old)
            self.x("INSERT OR IGNORE INTO insight SELECT ?,host,kind,value,first_seen,last_seen,count FROM insight "
                   "WHERE device_id=?", new, old)
            self.x("INSERT INTO port SELECT ?,proto,port,first_seen,last_seen FROM port WHERE device_id=? "
                   "ON CONFLICT(device_id,proto,port) DO UPDATE SET first_seen=min(first_seen,excluded.first_seen), "
                   "last_seen=max(last_seen,excluded.last_seen)", new, old)
            self.x("INSERT OR IGNORE INTO rhythm SELECT ?,domain,seconds,last_seen FROM rhythm WHERE device_id=?", new, old)
            self.x("INSERT OR IGNORE INTO history SELECT minute,?,host,remote,port,proto,dir,up,down,conns,dns FROM history "
                   "WHERE device_id=?", new, old)
            self.x("INSERT OR IGNORE INTO mute SELECT ?,rule FROM mute WHERE device_id=?", new, old)
            self.x("UPDATE OR IGNORE evidence SET device_id=? WHERE device_id=?", new, old)
            self.x("INSERT INTO blocked_hit SELECT day,?,domain,n,last FROM blocked_hit WHERE device_id=? "
                   "ON CONFLICT(day,device_id,domain) DO UPDATE SET n=n+excluded.n, last=max(last,excluded.last)", new, old)
            for t in ("traffic", "target", "baseline", "insight", "rhythm", "history", "evidence", "blocked_hit",
                      "port", "mute"):
                self.x(f"DELETE FROM {t} WHERE device_id=?", old)
            for t in ("addr", "alert", "block"):
                self.x(f"UPDATE {t} SET device_id=? WHERE device_id=?", new, old)
            self.x("DELETE FROM device WHERE id=?", old)

    def cleanup(self, now, days_target, days_traffic):
        """Deletes old data. Returns the evidence files that are no longer referenced."""
        with self.tx():
            self.x("DELETE FROM target WHERE day<?", local_day(now) - days_target)
            self.x("DELETE FROM traffic WHERE hour<?", int(now // 3600) - days_traffic * 24)
            self.x("DELETE FROM alert WHERE last_ts<? AND state<>'open'", now - days_traffic * 86400)
            self.x("DELETE FROM audit WHERE ts<?", now - days_traffic * 86400)
            self.x("DELETE FROM insight WHERE last_seen<?", now - days_target * 86400)
            self.x("DELETE FROM rhythm WHERE last_seen<?", now - 14 * 86400)
            self.x("DELETE FROM port WHERE last_seen<?", now - days_target * 86400)
            self.x("DELETE FROM history WHERE minute<?", int(now // 60) - 3 * 1440)
            self.x("DELETE FROM incident WHERE id NOT IN (SELECT incident FROM alert)")
            self.x("DELETE FROM addr WHERE last_seen<?", now - 14 * 86400)
            self.x("DELETE FROM blocked_hit WHERE last<?", now - 30 * 86400)
            old = [r["file"] for r in self.q("SELECT file FROM evidence WHERE changed<?", now - EVIDENCE_DAYS * 86400)]
            self.x("DELETE FROM evidence WHERE changed<?", now - EVIDENCE_DAYS * 86400)
        return old


class _Tx:
    def __init__(self, store):
        self.s = store

    def __enter__(self):
        self.s.lock.acquire()
        self.nested = self.s.db.in_transaction
        if not self.nested:
            self.s.db.execute("BEGIN")

    def __exit__(self, et, *_):
        try:
            if not self.nested:
                self.s.db.execute("ROLLBACK" if et else "COMMIT")
        finally:
            self.s.lock.release()
