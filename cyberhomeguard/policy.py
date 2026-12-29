"""Monitor or Action: the only place where something gets blocked or released.

There are two kinds of blocks. A domain is blocked for the whole home network, through every module that can do it
(AdGuard, the DNS filter of the FRITZ!Box, the own DNS server). A device is cut off from the internet through the
FRITZ!Box; that is far more drastic and has its own switch, which is off by default.
"""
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
# A blocked domain is gone for everybody. Only rules that rest on a list may do that without asking.
AUTO_DOMAIN = {"threat", "tracker"}
# Who did something (audit log, block origin); shown translated as who.<code>
UI, AUTO, TIMEOUT, SYSTEM = "ui", "auto", "timeout", "system"


class PolicyError(Exception):
    """Carries a translatable message: PolicyError("err.key", param=...)."""

    def __init__(self, key, **params):
        super().__init__(key)
        self.key, self.params = key, params


def rule_of(store, aid):
    return store.one("SELECT rule FROM alert WHERE id=?", aid)["rule"]


class Policy:
    def __init__(self, store):
        self.store, self.modules, self.notify = store, [], lambda aid: None
        self.lock, self.jobs = threading.RLock(), queue.Queue()
        self._merge()

    def _merge(self):
        """Until 0.9.16 a domain was blocked per device. One block per domain is left, the one that lasts longest."""
        seen = set()
        for b in self.store.q("SELECT id, domain FROM block WHERE domain IS NOT NULL AND state IN ('active','error') "
                              "ORDER BY until IS NOT NULL, until DESC, id"):
            if b["domain"] in seen:
                self.store.x("UPDATE block SET state='released', error='' WHERE id=?", b["id"])
            seen.add(b["domain"])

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

    @property
    def device_block(self):
        """May whole devices be cut off from the internet?"""
        return bool(self.store.get("values", {}).get("device_block"))

    def set_device_block(self, on, who=UI):
        """Existing blocks of devices stay: whoever cut a device off has a reason, and can release it any time."""
        with self.lock:
            if on == self.device_block:
                return
            self.store.set("values", {**self.store.get("values", {}), "device_block": on})
            self.store.log(who, msg("log.device_block_on" if on else "log.device_block_off"))
            if on and self.mode == ACTION:
                self._propose_open("device")
            elif not on:
                for a in self.store.q("SELECT id, rule FROM alert WHERE state='open'"):
                    if self._scope(a["rule"]) == "device":
                        self.store.x("UPDATE alert SET state='new', note=? WHERE id=?", msg("note.device_block_off"),
                                     a["id"])

    @staticmethod
    def _scope(rule):
        from .rules import RULES
        return RULES.get(rule, {}).get("scope")

    def _propose_open(self, only=None):
        """Unread alerts from the monitor time become proposals, never direct blocks."""
        from .rules import RULES
        saved = self.store.get("rules", {})
        for a in self.store.q("SELECT * FROM alert WHERE state='new'"):
            cfg = {**RULES[a["rule"]], **saved.get(a["rule"], {}), "mail": False}
            dev = self.store.one("SELECT * FROM device WHERE id=?", a["device_id"])
            if dev and cfg["action"] != "report" and only in (None, cfg["scope"]):
                self.on_alert(a["id"], {**cfg, "action": "ask"}, dev, a["domain"])

    def blocked(self, dev_id, domain):
        """The block of a domain (for all devices) or of a whole device, or None."""
        if domain:
            return self.store.one("SELECT * FROM block WHERE domain=? AND state IN ('active','error')", domain)
        return self.store.one("SELECT * FROM block WHERE device_id=? AND domain IS NULL AND state IN ('active','error')",
                              dev_id)

    def is_blocked(self, dev_id, domain):
        return bool(self.blocked(dev_id, domain))

    def domains(self):
        """All blocked domains. The modules take their rules from here."""
        return {r["domain"] for r in self.store.q("SELECT DISTINCT domain FROM block WHERE domain IS NOT NULL AND "
                                                  "state IN ('active','error')")}

    def active(self):
        return self.store.q("SELECT * FROM block WHERE state IN ('active','error')")

    def blockers(self, domain):
        """Every module that can block this now."""
        if not domain and not self.device_block:
            return []
        attr = "block_domain" if domain else "block_device"
        return [m for m in self.modules if getattr(m, attr, None) and m.ready]

    def blocker(self, domain):
        return next(iter(self.blockers(domain)), None)

    def module(self, name):
        return next((m for m in self.modules if m.name == name), None)

    # ------------------------------------------------------------ alerts

    def on_alert(self, aid, cfg, dev, domain):
        target = domain if cfg["scope"] == "target" else None
        what = ref("what.domain", domain=domain) if target else ref("what.device")
        action = cfg["action"]
        if action == "block" and target and rule_of(self.store, aid) not in AUTO_DOMAIN:
            action = "ask"
        if action != "report" and not target and dev["protected"]:
            action, note = "report", msg("note.protected")
        elif action != "report" and not target and not self.device_block:
            action, note = "report", msg("note.device_block_off")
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
            self._block_or_extend(dev_id, target, minutes, AUTO, msg("reason.alert", id=aid))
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
            self._block_or_extend(a["device_id"], a["domain"] if self._scope(a["rule"]) == "target" else None, minutes,
                                  who, msg("reason.alert", id=aid))
        self.store.x("UPDATE alert SET state=?, note=? WHERE id=?", "blocked" if approve else "done",
                     msg("note.blocked_by_you" if approve else "note.rejected_by_you"), aid)

    # ------------------------------------------------------------ blocking

    def _block_or_extend(self, dev_id, domain, minutes, origin, reason):
        """Several alerts can ask for the same block; the second one only makes it last longer if need be."""
        with self.lock:
            b = self.blocked(dev_id, domain)
            if not b:
                return self.block(dev_id, domain, minutes, origin, reason)
            until = time.time() + minutes * 60 if minutes else None
            if b["until"] and (until is None or until > b["until"]):
                self.store.x("UPDATE block SET until=? WHERE id=?", until, b["id"])

    def block(self, dev_id, domain, minutes, origin, reason=""):
        """domain: blocked for all devices, dev_id is only the one that gave the reason. None: cuts the device off."""
        with self.lock:
            if self.mode != ACTION:
                raise PolicyError("err.monitor_no_block")
            dev = self.store.one("SELECT * FROM device WHERE id=?", dev_id)
            if not dev:
                raise PolicyError("err.device_not_found")
            if not domain and dev["protected"]:
                raise PolicyError("err.device_protected")
            if self.is_blocked(dev_id, domain):
                raise PolicyError("err.already_blocked")
            if domain and is_ip_label(domain):
                raise PolicyError("err.no_ip_block")
            if not domain and not self.device_block:
                raise PolicyError("err.device_block_off")
            mods = self.blockers(domain) if domain else self.blockers(None)[:1]
            if not mods:
                raise PolicyError("err.no_blocker")
            if not domain and not dev["ip4"]:
                raise PolicyError("err.no_ipv4")
            done, failed = [], None
            for mod in mods:
                try:
                    if domain:
                        mod.block_domain(dev, domain, True)
                    else:
                        mod.block_device(dev, True)
                    done.append(mod.name)
                except Exception as e:
                    log.warning("blocking via %s failed: %s", mod.name, e)
                    failed = failed or (mod, e)
            if not done:
                raise PolicyError("err.module", module=failed[0].title, error=str(failed[1])) from failed[1]
            until = time.time() + minutes * 60 if minutes else None
            bid = self.store.x("INSERT INTO block(created,until,device_id,domain,module,ip,origin,reason,state) "
                               "VALUES(?,?,?,?,?,?,?,?,'active')", time.time(), until, dev_id, domain,
                               ", ".join(done), dev["ip4"] or "", origin, reason)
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
            try:
                if b["domain"]:
                    self._release_domain(dev, b)
                else:
                    mod = self.module(b["module"])
                    if not getattr(mod, "block_device", None):
                        raise RuntimeError(f"module {b['module']} is no longer active")
                    mod.block_device(dev, False)
            except Exception as e:
                if (b["state"], b["error"]) != ("error", str(e)):  # retried every few seconds: say it once
                    self.store.x("UPDATE block SET state='error', error=? WHERE id=?", str(e), bid)
                    log.warning("release %s failed: %s", bid, e)
                return False
            self.store.x("UPDATE block SET state='released', error='' WHERE id=?", bid)
            name = (dev["name"] or dev["hostname"] or dev["ip4"]) if dev else "?"
            self.store.log(who, msg("log.released_domain", device=name, domain=b["domain"]) if b["domain"]
                           else msg("log.released_device", device=name))
            return True

    def _release_domain(self, dev, b):
        """Through every module that has it. A module that is gone took its rules along (leaving) or has none."""
        had, failed = b["module"].split(", "), None
        for m in self.modules:
            if getattr(m, "block_domain", None) and (m.ready or m.name in had):
                try:
                    m.block_domain(dev, b["domain"], False)
                except Exception as e:
                    failed = failed or e
        if failed:
            raise failed

    def leaving(self, name):
        """The module is about to be switched off or pointed elsewhere: nothing of ours may stay behind."""
        mod = self.module(name)
        for b in self.active():
            if not b["domain"] and b["module"] == name:
                self.release(b["id"], SYSTEM)
        if getattr(mod, "withdraw", None):
            try:
                with self.lock:
                    mod.withdraw()
            except Exception as e:
                log.warning("%s: own rules could not be removed: %s", name, e)

    def tick(self, now):
        if self.store.get("moved"):
            return  # the blocks belong to the installation that took over
        for b in self.active():
            if (b["until"] and b["until"] <= now) or b["state"] == "error" or self.mode == MONITOR:
                self.release(b["id"], TIMEOUT)
