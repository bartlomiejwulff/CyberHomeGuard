"""Wires the core and the modules together and keeps the clockwork running."""
import json
import logging
import os
import secrets
import sys
import threading
import time

from . import config, module, playbook
from .engine import Engine
from .i18n import human_bytes, render, t
from .policy import SYSTEM, Policy
from .registry import LocalNets, Registry
from .rules import RANK, RULES, Rules, alert_view
from .store import Store, day_start, local_day
from .threats import Threats
from .transfer import Transfer
from .updates import Updates

log = logging.getLogger("cyberhomeguard")
CRITICAL_AGAIN = 3600


class App:
    def __init__(self, cfg, db=None, tolerant=False):
        """tolerant: a module with incomplete settings is left out instead of stopping everything."""
        self.data_dir = cfg["general"]["data_dir"]
        self.store = Store(db or f"{self.data_dir}/cyberhomeguard.db")
        self.file_cfg = cfg  # as in config.toml; the web interface can override parts of it
        cfg = config.apply_overlay(cfg, self.store.get("config", {}))
        g = cfg["general"]
        self.cfg, self.lang = cfg, g.get("language", "en")
        self.run_id = secrets.token_hex(4)  # tells the web interface when the restart is through
        self.restart_hook = None  # tests and the demo replace the restart
        self.nets = LocalNets(cfg["network"]["local_nets"])
        self.policy, self.threats = Policy(self.store), Threats(self.store, cfg["detection"]["proxies"])
        self.asn = None
        self.rules = Rules(self.store, self.policy, cfg["detection"]["trackers"])
        self.registry = Registry(self.store, self.nets, g["learn_days"], self.rules.new_device)
        self.rules.cut_off = self.registry.cut_off
        self.rules.is_proxy, self.rules.ignored = self.threats.is_proxy, self.threats.ignored
        self.engine = Engine(self.store, self.registry, self.nets, self.rules, self.threats)
        self.engine.store_dir = self.data_dir
        self.modules, self.stopping, self._dom = [], threading.Event(), (0, set())
        self.updates, self.transfer = Updates(self), Transfer(self)
        self.moved = bool(self.store.get("moved"))  # another installation took over: this one only keeps its data
        for name, mc in cfg["module"].items():
            if self.moved and name != "dns":  # devices may use the own DNS server; without it they have no internet
                continue
            if mc.get("enabled", True):
                try:
                    self.modules.append(module.load(name, mc, self))
                except (ValueError, KeyError, OSError) as e:
                    if not tolerant:
                        raise
                    self.modules.append(module.Broken(name, mc, self, e))
        self.policy.modules, self.policy.notify = self.modules, self.notify

    def _cleanup(self, g):
        for name in self.store.cleanup(time.time(), g["target_days"], g["history_days"]):
            try:
                os.remove(os.path.join(self.data_dir, "evidence", os.path.basename(name)))
            except OSError:
                pass

    def notify(self, aid):
        """Passes an alert to the notifying modules, with texts in the configured language."""
        a, lang = alert_view(self.store, aid), self.lang
        if a["incident"] != a["id"]:  # part of a running incident: only report if it gets worse
            # A further critical finding is news again after an hour, even if the first one was never looked at
            since = a["ts"] - CRITICAL_AGAIN if a["level"] == "critical" else 0
            head = self.store.q("SELECT level FROM alert WHERE incident=? AND id<>? AND mailed=1 AND ts>?",
                                a["incident"], aid, since)
            if head and RANK.get(a["level"], 9) >= min(RANK.get(h["level"], 9) for h in head):
                return
        a["details"] = json.loads(a.get("details") or "{}")
        evs = a["details"].get("events") or [{}]
        ev, dev = evs[-1], self.store.one("SELECT * FROM device WHERE id=?", a["device_id"]) or {}
        a["event"] = ev
        a["context"] = self.asn.lookup(ev["remote"]) if self.asn and ev.get("remote") else None
        a["title"] = t(lang, f"rule.{a['rule']}.title")
        a["text"], a["note"] = render(a["text"], lang), render(a["note"], lang)
        a["time"] = time.strftime(t(lang, "fmt.datetime"), time.localtime(a["ts"]))
        a["step"] = playbook.first_step(a["rule"], {
            "ip": ev.get("remote"), "port": ev.get("remote_port"), "lport": ev.get("local_port"),
            "name": a["domain"] or ev.get("name"), "device": a["device"], "device_ip": dev.get("ip4")}, lang)
        url = self.cfg["web"].get("address", "").rstrip("/")
        a["link"] = f"{url}/#incident-{a['incident']}" if url else ""
        for m in self.modules:
            if m.alert:
                m.alert(a)
        self.store.x("UPDATE alert SET mailed=1 WHERE id=?", aid)

    def message(self, subject, text):
        """Operational message, not an alert about a device. subject and text are i18n references."""
        log.warning("%s: %s", render_ref(subject, "en"), render_ref(text, "en"))
        self.store.log(SYSTEM, json.dumps(subject, ensure_ascii=False))
        for m in self.modules:
            if m.report and m.ready:
                try:
                    m.report(render_ref(subject, self.lang), render_ref(text, self.lang) + "\n")
                except Exception as e:
                    log.warning("%s: %s", m.title, e)

    def domain_blocks(self):
        """Blocked domains for the own DNS server, cached for one second."""
        ts, data = self._dom
        if time.monotonic() - ts > 1:
            data = self.policy.domains()
            self._dom = (time.monotonic(), data)
        return data

    def start(self):
        for m in self.modules:
            m.start()
        g = self.cfg["general"]
        self._every(10, lambda: self.engine.flush(time.time()), "evaluation")
        self._every(15, lambda: self.policy.tick(time.time()), "blocks")
        self._every(20, self.registry.resolve_neighbours, "neighbours")
        self._every(900, self.registry.reverse_names, "names")
        self._every(3600, self.registry.classify_all, "categories")
        self.registry.classify_all()
        self._every(3600, self.nets.refresh, "networks")
        self._every(21600, lambda: self._cleanup(g), "cleanup")
        self._every(300, self.maybe_report, "report")
        self._every(0, self.policy.work, "automatic")
        self.updates.start()

    def _every(self, seconds, fn, name):
        def loop():
            while not self.stopping.wait(seconds):
                try:
                    fn()
                except Exception:
                    log.exception("error in %s", name)
                    self.stopping.wait(1)
        threading.Thread(target=loop, name=name, daemon=True).start()

    def restart(self, delay=1.5):
        """Starts the service anew, e.g. after settings were changed in the web interface. Same process (systemd
        keeps watching it), all modules are built again from the configuration."""
        if self.restart_hook:
            return self.restart_hook()

        def go():
            time.sleep(delay)
            log.info("restarting")
            try:
                self.stop()
            finally:
                os.execv(sys.executable, [sys.executable, "-m", "cyberhomeguard", *sys.argv[1:]])
        threading.Thread(target=go, name="restart", daemon=True).start()

    def stop(self):
        self.stopping.set()
        for m in self.modules:
            m.stop()
        self.engine.flush(time.time())

    # ------------------------------------------------------------ report

    def maybe_report(self):
        kind, now = self.cfg["general"]["report"], time.localtime()
        today = local_day(time.time())
        if kind == "off" or now.tm_hour < 7 or (kind == "weekly" and now.tm_wday != 0):
            return
        if self.store.get("report_day") == today or not any(m.report and m.ready for m in self.modules):
            return
        subject, text = self.report(1 if kind == "daily" else 7)
        for m in self.modules:
            if m.report and m.ready:
                m.report(subject, text)
        self.store.set("report_day", today)

    def report(self, days):
        lang, today = self.lang, local_day(time.time())
        since = day_start(today - days)
        dev = self.store.q(
            "SELECT coalesce(d.name,d.hostname,d.ip4,d.key) n, sum(up) up, sum(down) down FROM traffic t "
            "JOIN device d ON d.id=t.device_id WHERE hour>=? GROUP BY d.id ORDER BY up DESC LIMIT 10", int(since // 3600))
        al = self.store.q("SELECT rule, count(*) n FROM alert WHERE ts>=? GROUP BY rule ORDER BY n DESC", since)
        lines = [t(lang, "report.period_days", n=days) if days > 1 else t(lang, "report.period_day"), "",
                 t(lang, "report.alerts")]
        lines += [f"  {a['n']:>4}  {t(lang, 'rule.' + a['rule'] + '.title')}" for a in al if a["rule"] in RULES] or [
            "  " + t(lang, "report.none")]
        lines += ["", t(lang, "report.devices")]
        lines += [f"  {human_bytes(d['up'], lang):>8} ↑  {human_bytes(d['down'], lang):>8} ↓  {d['n']}" for d in dev] or [
            "  " + t(lang, "report.no_data")]
        return t(lang, "report.daily" if days == 1 else "report.weekly"), "\n".join(lines) + "\n"


def render_ref(value, lang):
    """i18n reference (dict) or plain text -> text."""
    if isinstance(value, dict) and "k" in value:
        return t(lang, value["k"], **value.get("p", {}))
    return str(value)
