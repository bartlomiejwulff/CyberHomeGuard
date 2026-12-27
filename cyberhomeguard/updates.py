"""Is there a newer version? One small request a day to GitHub; nothing about this installation is sent along."""
import logging
import re
import threading
import urllib.request

from . import __version__
from .i18n import ref

log = logging.getLogger("cyberhomeguard")
SOURCE = "https://raw.githubusercontent.com/bartlomiejwulff/CyberHomeGuard/main/cyberhomeguard/__init__.py"
CHANGES = "https://github.com/bartlomiejwulff/CyberHomeGuard/blob/main/CHANGELOG.md"
FIRST, EVERY = 120, 86400  # seconds after the start, then once a day


def number(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:3])


class Updates:
    def __init__(self, app):
        self.app, self.url = app, SOURCE

    @property
    def enabled(self):
        return self.app.cfg["general"].get("update_check", True)

    def available(self):
        """The newer version, if there is one, else None."""
        v = self.app.store.get("update_latest")
        return v if self.enabled and v and number(v) > number(__version__) else None

    def start(self):
        def loop():
            wait = FIRST
            while not self.app.stopping.wait(wait):
                wait = EVERY
                try:
                    self.check()
                except Exception as e:  # no internet, GitHub away: try again tomorrow
                    log.info("check for a new version not possible: %s", e)
        threading.Thread(target=loop, name="updates", daemon=True).start()

    def check(self):
        if not self.enabled:
            return None
        req = urllib.request.Request(self.url, headers={"User-Agent": "cyberhomeguard"})
        with urllib.request.urlopen(req, timeout=20) as r:
            m = re.search(r'__version__\s*=\s*"([0-9.]+)"', r.read(65536).decode("utf-8", "replace"))
        if not m:
            return None
        latest = m[1]
        self.app.store.set("update_latest", latest)
        if number(latest) > number(__version__) and self.app.store.get("update_mailed") != latest:
            log.info("new version %s available (running %s)", latest, __version__)
            self.app.store.set("update_mailed", latest)  # one mail per new version
            self.app.message(ref("upd.subject", v=latest), ref("upd.text", v=latest, now=__version__, url=CHANGES))
        return latest
