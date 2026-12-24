"""Monitor or Action: the only place where something gets blocked or released."""
import logging
import queue
import threading
import time

from .i18n import msg, ref
from .names import is_ip_label
from .rules import shown

log = logging.getLogger("policy")
MONITOR, ACTION = "monitor", "action"
MAX_AUTO_PER_HOUR = 5
# Who did something (audit log, block origin); shown translated as who.<code>
UI, AUTO, TIMEOUT, SYSTEM = "ui", "auto", "timeout", "system"


class PolicyError(Exception):
    """Carries a translatable message: PolicyError("err.key", param=...)."""

    def __init__(self, key, **params):
        super().__init__(key)
        self.key, self.params = key, params


class Policy:
    def __init__(self, store):
        self.store, self.modules, self.notify = store, [], lambda aid: None
        self.lock, self.jobs = threading.RLock(), queue.Queue()

    @property
    def mode(self):
        return self.store.get("mode", MONITOR)

    def set_mode(self, mode, who=UI):
        if mode not in (MONITOR, ACTION):
            raise PolicyError("err.unknown_mode")
        failed = []
        with self.lock:
            if mode == self.mode:
                return failed
            self.store.set("mode", mode)
            self.store.log(who, msg("log.mode", mode=mode.capitalize()))
            if mode == MONITOR:  # Monitor means: no intervention, not even one from before
                for b in self.active():
                    if not self.release(b["id"], who):
                        failed.append(b["id"])
                self.store.x("UPDATE alert SET state='new', note=? WHERE state='open'", msg("note.monitor"))
            else:
                self._propose_open()
        return failed

    def _propose_open(self):
        """Unread alerts from the monitor time become proposals, never direct blocks."""
        from .rules import RULES
        saved = self.store.get("rules", {})
        for a in self.store.q("SELECT * FROM alert WHERE state='new'"):
            cfg = {**RULES[a["rule"]], **saved.get(a["rule"], {}), "mail": False}
            dev = self.store.one("SELECT * FROM device WHERE id=?", a["device_id"])
            if dev and cfg["action"] != "report":
                self.on_alert(a["id"], {**cfg, "action": "ask"}, dev, a["domain"])

    def is_blocked(self, dev_id, domain):
        return bool(self.store.one("SELECT 1 FROM block WHERE device_id=? AND domain IS ? AND "
                                   "state IN ('active','error')", dev_id, domain))

    def active(self):
        return self.store.q("SELECT * FROM block WHERE state IN ('active','error')")

    def blocker(self, domain):
        attr = "block_domain" if domain else "block_device"
        return next((m for m in self.modules if getattr(m, attr, None) and m.ready), None)

    def module(self, name):
        return next((m for m in self.modules if m.name == name), None)

    # ------------------------------------------------------------ alerts

    def on_alert(self, aid, cfg, dev, domain):
        target = domain if cfg["scope"] == "target" else None
        b = self.blocker(target) if target else None
        what = (ref("what.domain" if getattr(b, "per_device", True) else "what.domain_all", domain=domain) if target
                else ref("what.device"))
        action = cfg["action"]
        if action != "report" and dev["protected"]:
            action, note = "report", msg("note.protected")
        elif action == "report":
            note = ""
        elif self.mode == MONITOR:
            note = msg("note.monitor_block" if action == "block" else "note.monitor_ask", what=what)
            action = "report"
        elif target and is_ip_label(target):
            action, note = "report", msg("note.no_ip_block")
        elif not self.blocker(target):
            action, note = "report", msg("note.no_domain_blocker" if target else "note.no_blocker")
        elif action == "block" and self._auto_count() >= MAX_AUTO_PER_HOUR:
            action, note = "ask", msg("note.emergency_brake")
        else:
            note = msg("note.proposal", what=what)
        self.store.x("UPDATE alert SET state=?, note=? WHERE id=?",
                     "open" if action in ("ask", "block") else "new", note, aid)
        if action == "block":
            self.jobs.put((aid, dev["id"], target))
        elif cfg["mail"] and cfg["level"] in shown(self.store.get("values", {})):
            self.notify(aid)

    def _auto_count(self):
        n = self.store.one("SELECT count(*) n FROM block WHERE origin=? AND created>?", AUTO, time.time() - 3600)["n"]
        return n + self.jobs.qsize()

    def work(self):
        """Processes automatic blocks; own thread, so a slow router does not hold anything up."""
        aid, dev_id, target = self.jobs.get()
        minutes = self.store.get("values", {}).get("block_minutes", 60)
        try:
            self.block(dev_id, target, minutes, AUTO, msg("reason.alert", id=aid))
            state, note = "blocked", msg("note.auto_blocked", minutes=minutes)
        except PolicyError as e:
            state, note = "open", msg("note.auto_failed", error=ref(e.key, **e.params))
        self.store.x("UPDATE alert SET state=?, note=? WHERE id=?", state, note, aid)
        self.notify(aid)

    def decide(self, aid, approve, minutes=None, who=UI):
        a = self.store.one("SELECT * FROM alert WHERE id=?", aid)
        if not a or a["state"] != "open":
            raise PolicyError("err.not_waiting")
        if approve:
            from .rules import RULES
            scope = RULES[a["rule"]]["scope"]
            self.block(a["device_id"], a["domain"] if scope == "target" else None, minutes, who,
                       msg("reason.alert", id=aid))
        self.store.x("UPDATE alert SET state=?, note=? WHERE id=?", "blocked" if approve else "done",
                     msg("note.blocked_by_you" if approve else "note.rejected_by_you"), aid)

    # ------------------------------------------------------------ blocking

    def block(self, dev_id, domain, minutes, origin, reason=""):
        with self.lock:
            if self.mode != ACTION:
                raise PolicyError("err.monitor_no_block")
            dev = self.store.one("SELECT * FROM device WHERE id=?", dev_id)
            if not dev:
                raise PolicyError("err.device_not_found")
            if dev["protected"]:
                raise PolicyError("err.device_protected")
            if self.is_blocked(dev_id, domain):
                raise PolicyError("err.already_blocked")
            if domain and is_ip_label(domain):
                raise PolicyError("err.no_ip_block")
            mod = self.blocker(domain)
            if not mod:
                raise PolicyError("err.no_blocker")
            if not dev["ip4"]:
                raise PolicyError("err.no_ipv4")
            try:
                if domain:
                    mod.block_domain(dev, domain, True)
                else:
                    mod.block_device(dev, True)
            except Exception as e:
                log.warning("blocking via %s failed: %s", mod.name, e)
                raise PolicyError("err.module", module=mod.title, error=str(e)) from e
            until = time.time() + minutes * 60 if minutes else None
            bid = self.store.x("INSERT INTO block(created,until,device_id,domain,module,ip,origin,reason,state) "
                               "VALUES(?,?,?,?,?,?,?,?,'active')", time.time(), until, dev_id, domain, mod.name,
                               dev["ip4"], origin, reason)
            name = dev["name"] or dev["hostname"] or dev["ip4"]
            self.store.log(origin, msg("log.blocked_domain", device=name, domain=domain) if domain
                           else msg("log.blocked_device", device=name))
            return bid

    def release(self, bid, who=UI):
        """Releases a block. If that fails, it stays as an error and is retried."""
        with self.lock:
            b = self.store.one("SELECT * FROM block WHERE id=? AND state IN ('active','error')", bid)
            if not b:
                return True
            dev = self.store.one("SELECT * FROM device WHERE id=?", b["device_id"])
            mod = self.module(b["module"])
            try:
                if not mod:
                    raise RuntimeError(f"module {b['module']} is no longer active")
                if b["domain"]:
                    mod.block_domain(dev, b["domain"], False)
                else:
                    mod.block_device(dev, False)
            except Exception as e:
                self.store.x("UPDATE block SET state='error', error=? WHERE id=?", str(e), bid)
                log.warning("release %s failed: %s", bid, e)
                return False
            self.store.x("UPDATE block SET state='released', error='' WHERE id=?", bid)
            name = (dev["name"] or dev["hostname"] or dev["ip4"]) if dev else "?"
            self.store.log(who, msg("log.released_domain", device=name, domain=b["domain"]) if b["domain"]
                           else msg("log.released_device", device=name))
            return True

    def tick(self, now):
        for b in self.active():
            if (b["until"] and b["until"] <= now) or b["state"] == "error" or self.mode == MONITOR:
                self.release(b["id"], TIMEOUT)
