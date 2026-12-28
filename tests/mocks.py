"""Fake counterparts: FRITZ!Box, AdGuard Home and a mail server."""
import hashlib
import json
import os
import re
import socketserver
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from cyberhomeguard.module.fritzbox import login_response


def serve(handler, cert=None, **attrs):
    """cert: name of a self-signed test certificate next to this file; the server then speaks HTTPS."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if cert:
        srv.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv.context.load_cert_chain(os.path.join(os.path.dirname(__file__), cert))
        srv.socket = srv.context.wrap_socket(srv.socket, server_side=True)
    srv.daemon_threads = True
    for k, v in attrs.items():
        setattr(srv, k, v)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()

    def out(self, text, code=200, ctype="text/xml", **head):
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in head.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(data)


CHALLENGE = "2$1000$" + "ab" * 16 + "$500$" + "cd" * 16
SID = "0123456789abcdef"


class Fritz(Quiet):
    """srv: password, stream (bytes), disallow (dict ip->'0'/'1')"""

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/login_sid.lua":
            return self.out(f"<SessionInfo><SID>{'0' * 16}</SID><Challenge>{CHALLENGE}</Challenge><BlockTime>0</BlockTime></SessionInfo>")
        if u.path == "/cgi-bin/capture_notimeout":
            q, srv = parse_qs(u.query), self.server
            if q["capture"] == ["Stop"]:
                srv.stops = getattr(srv, "stops", []) + [q["iface"][0]]
                if srv.__dict__.get("busy") == q["iface"][0] or (q["iface"] == ["stopall"] and srv.__dict__.get("busy") != "hart"):
                    srv.busy = None
                return self.out("")
            if srv.__dict__.get("busy") and q["ifaceorminor"] == ["2-0"]:  # busy: empty; otherwise only the file header
                self.send_response(200)
                self.end_headers()
                return self.wfile.write(srv.stream[:24] if srv.busy == "kopf" else b"")
            if q["sid"] != [SID] or q["ifaceorminor"][0] not in srv.__dict__.get("ifaces", ["2-0"]):
                return self.out("<html>nein</html>", ctype="text/html")
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            for i in range(0, len(self.server.stream), 777):  # odd block sizes like in real life
                self.wfile.write(self.server.stream[i:i + 777])
            self.wfile.flush()
            self.server.hold.wait(20)
            return None
        if u.path == "/tr64desc.xml":
            s = "".join(f"<service><serviceType>urn:dslforum-org:service:{n}:1</serviceType><controlURL>/c/{n}</controlURL></service>"
                        for n in ("Hosts", "X_AVM-DE_HostFilter", "DeviceInfo", "WANCommonInterfaceConfig"))
            return self.out(f'<root xmlns="urn:dslforum-org:device-1-0"><device><serviceList>{s}</serviceList></device></root>')
        if u.path == "/hosts.xml":
            return self.out("<List><Item><IPAddress>192.168.178.60</IPAddress><MACAddress>02:00:00:00:01:3C</MACAddress>"
                            "<HostName>Samsung-TV</HostName><X_AVM-DE_WANAccess>granted</X_AVM-DE_WANAccess></Item>"
                            "<Item><IPAddress>192.168.178.10</IPAddress><MACAddress>02:00:00:00:01:0A</MACAddress>"
                            "<HostName>rustdeskserver</HostName><X_AVM-DE_WANAccess>denied</X_AVM-DE_WANAccess>"
                            "</Item></List>")
        return self.out("", 404)

    def do_POST(self):
        body = self.body()
        if self.path.startswith("/login_sid.lua"):
            ok = parse_qs(body)["response"][0] == login_response(CHALLENGE, self.server.password)
            return self.out(f"<SessionInfo><SID>{SID if ok else '0' * 16}</SID></SessionInfo>")
        if self.path == "/data.lua" and "page=cap" in body:
            return self.out('<button id="uiStart_3" name="start" value="2-0">x</button><button type="submit" value="2;0;wan" id="uiStop_3">y</button>')
        if self.path == "/data.lua":
            return self.out(json.dumps({"data": {"cpuutil": {"series": [[10, 23]]}}}), ctype="application/json")
        auth = dict(re.findall(r'(\w+)="?([^",]+)"?', self.headers.get("Authorization", "")))
        md5 = lambda s: hashlib.md5(s.encode()).hexdigest()
        want = md5(":".join((md5(f"u:HTTPS Access:{self.server.password}"), "abc", auth.get("nc", ""), auth.get("cnonce", ""),
                             "auth", md5("POST:" + self.path))))
        if auth.get("response") != want:
            return self.out("", 401, WWW_Authenticate='Digest realm="HTTPS Access", nonce="abc", algorithm=MD5, qop="auth"')
        action = self.headers["SoapAction"].split("#")[1]
        ip = (re.search(r"<NewIPv4Address>(.*?)<", body) or [0, ""])[1]
        if action == "X_AVM-DE_GetHostListPath":
            res = "<NewX_AVM-DE_HostListPath>/hosts.xml</NewX_AVM-DE_HostListPath>"
        elif action == "GetInfo":
            res = ("<NewModelName>FRITZ!Box Test</NewModelName><NewSoftwareVersion>8.50</NewSoftwareVersion>"
                   f"<NewUpTime>{getattr(self.server, 'uptime', 100000)}</NewUpTime>")
        elif action.startswith("GetTotalBytes"):
            way = action[len("GetTotalBytes"):]
            res = f"<NewTotalBytes{way}>{self.server.wan[way]}</NewTotalBytes{way}>"
        elif action == "GetWANAccessByIP":
            res = f"<NewDisallow>{self.server.disallow.get(ip, '0')}</NewDisallow>"
        else:
            self.server.disallow[ip] = re.search(r"<NewDisallow>(.)<", body)[1]
            res = ""
        return self.out(f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:R xmlns:u="x">{res}</u:R></s:Body></s:Envelope>')


class AdGuard(Quiet):
    """srv: rules (list), log (list)"""

    def do_GET(self):
        p = urlsplit(self.path).path.removeprefix("/control/")
        data = {"status": {"running": True}, "querylog": {"data": self.server.log, "oldest": ""},
                "filtering/status": {"user_rules": self.server.rules}}[p]
        self.out(json.dumps(data), ctype="application/json")

    def do_POST(self):
        self.server.rules = json.loads(self.body())["rules"]
        self.out("", ctype="text/plain")


class Smtp(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            w = lambda s: self.wfile.write(s.encode() + b"\r\n")
            w("220 test")
            while line := self.rfile.readline():
                cmd = line[:4].upper()
                if cmd == b"DATA":
                    w("354 los")
                    msg = b""
                    while (line := self.rfile.readline()) != b".\r\n":
                        msg += line
                    self.server.mails.append(msg)
                w("221 tschuess" if cmd == b"QUIT" else "250 ok")
                if cmd == b"QUIT":
                    return

    def __init__(self):
        super().__init__(("127.0.0.1", 0), self.H)
        self.mails = []
        threading.Thread(target=self.serve_forever, daemon=True).start()
