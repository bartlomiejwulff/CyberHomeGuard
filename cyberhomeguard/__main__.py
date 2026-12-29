import argparse
import getpass
import logging
import os
import signal
import sys
import tempfile
import threading
import time

from . import __version__, config, transfer
from .app import App

COMMANDS = {
    "start": "run the service",
    "password": "set the password for the web interface",
    "test-fritzbox": "feasibility test with your FRITZ!Box",
    "diagnose": "find out why the capture breaks off",
    "stop-captures": "stop all captures on the FRITZ!Box",
    "check": "check the configuration",
    "config": "edit the configuration, check it and restart (installed command only)",
    "migrate": "take over an installation of Heimwaechter (configuration, database, data)",
    "release": "release all blocks, before uninstalling",
    "demo": "web interface with made-up data",
    "setup-code": "show the code for the first setup in the browser",
}


def serve(app):
    from .web import Server
    srv = Server(app)
    stop = []  # no threading.Event: its set() can deadlock with wait() inside the signal handler
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.append(1))
    app.start()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    logging.info("web interface on port %s", app.cfg["web"]["port"])
    while not stop:
        time.sleep(.5)
    srv.shutdown()
    app.stop()


def set_password(store):
    from .web import hash_password
    a = getpass.getpass("New password (at least 10 characters): ")
    if len(a) < 10:
        return print("Too short, nothing changed.") or 1
    if a != getpass.getpass("Once more: "):
        return print("The entries differ, nothing changed.") or 1
    store.set("password", hash_password(a))
    print("Password set.")
    return 0


def main():
    p = argparse.ArgumentParser(prog="cyberhomeguard", description="Monitors and protects the home network.",
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="commands:\n" + "\n".join(f"  {k:<15}{v}" for k, v in COMMANDS.items()))
    p.add_argument("command", choices=list(COMMANDS), metavar="command")
    p.add_argument("-c", "--config", default=os.environ.get("CYBERHOMEGUARD_CONFIG", "/etc/cyberhomeguard/config.toml"))
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--port", type=int, help="demo only")
    p.add_argument("--old-config", default="/etc/heimwaechter/config.toml", help="migrate only")
    a = p.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if a.command == "config":
        print("Please use the installed command: cyberhomeguard config")
        return 1
    if a.command == "migrate":
        from . import migrate
        return migrate.run(a.old_config, a.config)
    if a.command == "demo":
        from . import sim
        from .web import hash_password
        cfg = {k: dict(v) for k, v in config.DEFAULTS.items()}
        cfg["general"].update(data_dir=tempfile.mkdtemp(prefix="cyberhomeguard-"), report="off")
        cfg["web"].update(port=a.port or 8090, listen="127.0.0.1" if a.port is None else "0.0.0.0")
        cfg["module"] = {"simulation": {"class": "cyberhomeguard.sim:DemoModule"}}
        app = App(cfg)
        app.restart_hook = lambda: None  # the demo keeps running as it is
        sim.backfill(app)
        app.store.set("password", hash_password("demo"))
        print(f"Demo with made-up data: http://localhost:{cfg['web']['port']}  password: demo")
        serve(app)
        return 0

    try:
        cfg = config.load(a.config)
        if a.command == "test-fritzbox":
            from . import probe
            return probe.run(cfg)
        if a.command == "diagnose":
            from . import diagnose
            return diagnose.run(cfg)
        if a.command == "stop-captures":
            from .module import secret
            from .module.fritzbox import Client
            mc = cfg["module"]["fritzbox"]
            Client(mc.get("host", "fritz.box"), mc.get("user", ""), secret(mc)).stop_captures()
            print("The FRITZ!Box was told to stop all captures. Stuck ones are sometimes only freed after "
                  "about 16 minutes or a restart.")
            return 0
        if a.command == "start" and transfer.apply(cfg["general"]["data_dir"]):
            logging.info("data of the other installation taken over")
        # "check" names mistakes; everything else runs on, so that they can be corrected in the web interface
        app = App(cfg, tolerant=a.command != "check")
    except (config.ConfigError, ValueError, KeyError, OSError, ImportError) as e:
        print(f"configuration: {e}", file=sys.stderr)
        return 2
    if a.command == "release":
        if app.moved:
            print("Another installation took over, the blocks are kept.")
            return 0
        failed = app.policy.set_mode("monitor")
        print(f"{len(failed)} blocks could not be released." if failed else "No blocks left.")
        return 1 if failed else 0
    if a.command == "password":
        return set_password(app.store)
    if a.command == "setup-code":
        from .web import setup_code
        code = setup_code(app)
        print(code or "Already set up. A new password: cyberhomeguard password")
        return 0
    if a.command == "check":
        print("Configuration OK. Modules:", ", ".join(m.title for m in app.modules) or "none")
        return 0
    serve(app)
    return 0


sys.exit(main())
