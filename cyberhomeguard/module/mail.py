"""Alerts by e-mail. Several alerts in quick succession end up in one message.

Mails are written in the language set under [general] language.
"""
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from ..i18n import ref, t
from . import Module, Outbox, secret

KEEP = 7 * 86400  # older alerts that could not be sent are no news any more
_RANK = {"critical": 0, "warning": 1, "info": 2}


def detail_lines(a, lang):
    ev, out = a.get("event") or {}, []
    if ev.get("remote"):
        way = {"out": t(lang, "mail.outbound"), "in": t(lang, "mail.inbound")}.get(ev.get("direction"), "")
        sure = "" if ev.get("sure", True) else t(lang, "mail.guessed")
        ports = t(lang, "mail.port", port=ev.get("remote_port")) + (
            t(lang, "mail.local_port", port=ev["local_port"]) if ev.get("local_port") else "")
        out.append(t(lang, "mail.connection", way=way, sure=sure, remote=ev["remote"], ports=ports,
                     proto=ev.get("proto", "")))
    if k := a.get("context"):
        out.append(t(lang, "mail.network", asn=k["asn"], operator=k["operator"], country=k["country"]))
    if source := (a.get("details") or {}).get("list"):
        out.append(t(lang, "mail.list", list=source))
    if a.get("step"):
        out.append(t(lang, "mail.step", step=a["step"]))
    if a.get("link"):
        out.append(t(lang, "mail.details", link=a["link"]))
    return out


class Mail(Module):
    title = "E-mail"

    def __init__(self, name, cfg, app):
        super().__init__(name, cfg, app)
        self.queue, self.sent = Outbox(app.store, "mail_queue", KEEP), []
        for k in ("server", "from", "to"):
            if not cfg.get(k):
                raise ValueError(f"[module.mail] '{k}' is missing")

    @property
    def lang(self):
        return self.app.lang

    def alert(self, a):
        self.queue.add(a)

    def run(self):
        self.ready, self.status = True, ref("mail.ready", to=self.recipients())
        delay, limit = self.cfg.get("batch_s", 120), self.cfg.get("max_per_hour", 10)
        while not self.stopping.wait(2):
            if not self.queue or time.time() - self.queue[0][0] < delay:
                continue
            self.sent = [s for s in self.sent if time.time() - s < 3600]
            if len(self.sent) >= limit:
                self.status = ref("mail.limit")
                continue
            batch = self.queue[:]
            self.send(*self.compose([a for _, a in batch]))  # on error the queue stays
            self.queue.drop(len(batch))
            self.sent.append(time.time())
            self.status = ref("mail.sent", time=time.strftime("%Y-%m-%d %H:%M"))

    def compose(self, alerts):
        lang = self.lang
        alerts = sorted(alerts, key=lambda a: _RANK.get(a["level"], 9))
        first = alerts[0]
        subject = f"{t(lang, 'level.' + first['level'])}: {first['title']}: {first['device']}"
        if len(alerts) > 1:
            subject += t(lang, "mail.more", n=len(alerts) - 1)
        parts = []
        for a in alerts[:50]:
            lines = [f"{t(lang, 'level.' + a['level'])}: {a['title']} – {a['device']}", t(lang, f"level.{a['level']}.meaning"),
                     a["text"], t(lang, "mail.time", time=a["time"])]
            lines += detail_lines(a, lang)
            if a["note"]:
                lines.append(a["note"])
            parts.append("\n".join(lines))
        url = self.app.cfg["web"].get("address")
        tail = t(lang, "mail.mode", mode=self.app.policy.mode.capitalize()) + (
            "\n" + t(lang, "mail.ui", url=url) if url else "")
        return subject, "\n\n".join(parts) + "\n\n" + tail + "\n"

    def report(self, subject, text):
        self.send(subject, text)

    def recipients(self):
        to = self.cfg["to"]
        return ", ".join(to) if isinstance(to, list) else to

    def send(self, subject, text):
        m = EmailMessage()
        # device names come from foreign devices: no line breaks into the header
        m["Subject"] = "[CyberHomeGuard] " + " ".join(subject.split())[:150]
        m["From"], m["To"], m["Date"], m["Message-ID"] = (self.cfg["from"], self.recipients(), formatdate(localtime=True),
                                                         make_msgid(domain=self.cfg["from"].split("@")[-1].strip(">")))
        m.set_content(text)
        mode, port = self.cfg.get("encryption", "starttls"), self.cfg.get("port", 587)
        ctx = ssl.create_default_context()
        cls = smtplib.SMTP_SSL if mode == "ssl" else smtplib.SMTP
        with cls(self.cfg["server"], port, timeout=30, **({"context": ctx} if mode == "ssl" else {})) as s:
            if mode == "starttls":
                s.starttls(context=ctx)
            if self.cfg.get("user"):
                s.login(self.cfg["user"], secret(self.cfg))
            s.send_message(m)
