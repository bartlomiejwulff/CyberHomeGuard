"""Sends alerts as JSON to a URL, e.g. to a webhook trigger in Home Assistant.

Texts (title, text, note, step) are in the language set under [general] language.
"""
import json
import queue
import urllib.request

from ..i18n import ref
from . import Module

FIELDS = ("id", "time", "rule", "title", "level", "device", "domain", "text", "note", "incident", "link", "step", "event")


class Webhook(Module):
    title = "Webhook"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.url, self.jobs = cfg["url"], queue.Queue(1000)

    def alert(self, a):
        if not self.jobs.full():
            self.jobs.put({k: a.get(k) for k in FIELDS})

    def run(self):
        self.ready, self.status = True, ref("status.ready")
        while not self.stopping.is_set():
            try:
                job = self.jobs.get(timeout=2)
            except queue.Empty:
                continue
            req = urllib.request.Request(self.url, json.dumps(job).encode(), {"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10).close()
