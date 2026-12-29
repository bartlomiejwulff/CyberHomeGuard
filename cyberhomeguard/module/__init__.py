"""Modules are interchangeable. The core only needs some data source, everything else is optional.

A module can have any of these abilities:
  data source     run() calls app.engine.packet(...) or app.engine.on_dns(...)
  inventory       run() calls app.registry.update_hosts([{ip, mac, name}])
  block device    block_device(dev, on)
  block domain    block_domain(dev, domain, on): for all devices; dev is only the one that gave the reason
  notify          alert(alert) and report(subject, text)

Own modules: [module.xyz] with class = "package.file:Class" in the configuration.
The module status is a translatable message: set self.status = ref("key", **params) or plain text.
"""
import importlib
import logging
import threading
import time

from ..i18n import ref

BUILTIN = {
    "fritzbox": "cyberhomeguard.module.fritzbox:FritzBox",
    "interface": "cyberhomeguard.module.interface:Interface",
    "dns": "cyberhomeguard.module.dns:DnsServer",
    "adguard": "cyberhomeguard.module.adguard:AdGuard",
    "mail": "cyberhomeguard.module.mail:Mail",
    "threats": "cyberhomeguard.module.lists:Lists",
    "webhook": "cyberhomeguard.module.webhook:Webhook",
    "fritzfilter": "cyberhomeguard.module.fritzfilter:FritzFilter",
}


class Module:
    title = "Module"
    ready = False
    block_device = block_domain = alert = report = None

    def __init__(self, name, cfg, app):
        self.name, self.cfg, self.app = name, cfg, app
        self.status, self.stopping = ref("status.starting"), threading.Event()
        self.log = logging.getLogger(name)

    def start(self):
        threading.Thread(target=self._loop, name=self.name, daemon=True).start()

    def _loop(self):
        wait = 5
        while not self.stopping.is_set():
            try:
                self.run()
                wait = 5
            except Exception as e:
                self.ready, self.status = False, ref("status.error", error=str(e))
                self.log.warning("%s (retrying in %s s)", e, wait)
                self.log.debug("details", exc_info=True)
            self.stopping.wait(wait)
            wait = min(wait * 2, 300)

    def run(self):
        self.stopping.wait()

    def stop(self):
        self.stopping.set()

    def abilities(self):
        """Ability codes, shown translated as ability.<code>."""
        return [attr for attr in ("block_device", "block_domain", "alert") if getattr(self, attr, None)]


class Broken(Module):
    """Stands in for a module whose settings are incomplete. Everything else keeps running, above all the web
    interface, where the settings can be corrected."""

    def __init__(self, name, cfg, app, error):
        super().__init__(name, cfg, app)
        self.title = name
        self.status = ref("status.error", error=f"missing setting {error}" if isinstance(error, KeyError) else str(error))

    def start(self):
        self.log.error("module not started: %s", self.status["p"]["error"])


class Outbox:
    """Alerts waiting to be sent. Kept in the database, so that a restart (every change of the settings) or a server
    that is away for a while does not lose them."""

    def __init__(self, store, key, max_age, size=500):
        self.store, self.key, self.size, self.lock = store, key, size, threading.Lock()
        self.items = [(t, a) for t, a in store.get(key, []) if time.time() - t < max_age]

    def __len__(self):
        return len(self.items)

    def __getitem__(self, i):
        return self.items[i]

    def add(self, a):
        with self.lock:
            if len(self.items) < self.size:
                self.items.append((time.time(), a))
                self.store.set(self.key, self.items)

    def drop(self, n):
        with self.lock:
            del self.items[:n]
            self.store.set(self.key, self.items)


def load(name, cfg, app):
    path = cfg.get("class") or BUILTIN.get(name)
    if not path:
        raise ValueError(f"unknown module '{name}'. Known: {', '.join(BUILTIN)}")
    mod, cls = path.split(":")
    return getattr(importlib.import_module(mod), cls)(name, cfg, app)


def secret(cfg, key="password"):
    """Password directly from the configuration or from a file (password_file)."""
    if cfg.get(key + "_file"):
        with open(cfg[key + "_file"], encoding="utf-8") as f:
            return f.read().strip()
    return cfg.get(key, "")
