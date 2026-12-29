"""Sends alerts as JSON to a URL, e.g. to a webhook trigger in Home Assistant.

Texts (title, text, note, step) are in the language set under [general] language.
"""
import json
import time
import urllib.request

from ..i18n import ref
from . import Module, Outbox

FIELDS = ("id", "time", "rule", "title", "level", "device", "domain", "text", "note", "incident", "link", "step", "event")
KEEP = 86400  # an automation should not react to something from days ago


class Webhook(Module):
    title = "Webhook"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.url, self.jobs = cfg["url"], Outbox(app.store, "webhook_queue", KEEP, 1000)
        if not self.url.startswith(("http://", "https://")):
            raise ValueError("[module.webhook] 'url' is missing")

    def alert(self, a):
        self.jobs.add({k: a.get(k) for k in FIELDS})

    def run(self):
        self.ready, self.status = True, ref("status.ready")
        while not self.stopping.wait(.5):
            while len(self.jobs) and not self.stopping.is_set():
                ts, job = self.jobs[0]
                if time.time() - ts < KEEP:
                    self._post(job)  # on error the alert stays and is sent later
                self.jobs.drop(1)

    def _post(self, job):
        req = urllib.request.Request(self.url, json.dumps(job).encode(), {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10).close()
