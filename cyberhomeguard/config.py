import copy
import os
import tomllib

DEFAULTS = {
    "general": {"data_dir": "/var/lib/cyberhomeguard", "learn_days": 14, "target_days": 90, "history_days": 365,
                "report": "weekly", "language": "en", "update_check": True},
    "network": {"local_nets": []},
    "web": {"listen": "0.0.0.0", "port": 8090, "address": ""},
    "detection": {"trackers": []},
    "module": {"threats": {"enabled": True}},
}
REPORTS = ("off", "daily", "weekly")
LANGUAGES = ("en", "de", "pl")


class ConfigError(Exception):
    pass


# What the web interface may change. Stored in the database as {path: value}; it overrides config.toml.
# Types: text, int (min, max), bool, choice (options), secret (never sent to the browser; empty = unchanged).
EDITABLE = [
    ("general", [("general.language", "choice", LANGUAGES), ("general.report", "choice", REPORTS),
                 ("web.address", "text"), ("general.update_check", "bool")]),
    ("fritzbox", [("module.fritzbox.host", "text"), ("module.fritzbox.user", "text"),
                  ("module.fritzbox.password", "secret"), ("module.fritzbox.https", "bool"),
                  ("module.fritzbox.interface", "text"),
                  ("module.fritzbox.fallback_interface", "text"),  # empty = no fallback
                  ("module.fritzbox.snaplen", "int", (128, 65535)), ("module.fritzbox.self_check", "bool")]),
    ("mail", [("module.mail.enabled", "bool"), ("module.mail.server", "text"), ("module.mail.port", "int", (1, 65535)),
              ("module.mail.encryption", "choice", ("starttls", "ssl", "none")), ("module.mail.user", "text"),
              ("module.mail.password", "secret"), ("module.mail.from", "text"), ("module.mail.to", "text")]),
    ("adguard", [("module.adguard.enabled", "bool"), ("module.adguard.url", "text"), ("module.adguard.user", "text"),
                 ("module.adguard.password", "secret")]),
    ("webhook", [("module.webhook.enabled", "bool"), ("module.webhook.url", "text")]),
    ("fritzfilter", [("module.fritzfilter.enabled", "bool"), ("module.fritzfilter.hagezi_pro", "bool"),
                     ("module.fritzfilter.add_detected", "bool")]),
    ("threats", [("module.threats.threatfox_key", "secret"), ("module.threats.asn", "bool")]),
]
FIELDS = {f[0]: f for _, fields in EDITABLE for f in fields}
FIELD_DEFAULTS = {"module.fritzbox.host": "192.168.178.1", "module.fritzbox.interface": "1-lan",
                  "module.fritzbox.fallback_interface": "3-0",
                  "module.fritzbox.snaplen": 1600, "module.fritzbox.self_check": True, "module.mail.port": 587,
                  "module.mail.encryption": "starttls", "module.threats.asn": True}


def get_path(cfg, path, default=None):
    node = cfg
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def check_value(path, value):
    """The value in its proper type; ConfigError for anything else."""
    f = FIELDS.get(path)
    if not f:
        raise ConfigError(f"not editable: {path}")
    kind = f[1]
    if kind == "bool" and isinstance(value, bool):
        return value
    if kind == "int" and isinstance(value, int) and not isinstance(value, bool) and f[2][0] <= value <= f[2][1]:
        return value
    if kind == "choice" and value in f[2]:
        return value
    if kind in ("text", "secret") and isinstance(value, str) and len(value) <= 500 and not any(c in value for c in "\r\n\0"):
        return value.strip() if kind == "text" else value
    raise ConfigError(f"invalid value for {path}")


def apply_overlay(cfg, overlay):
    """config.toml with the settings from the web interface on top."""
    cfg = copy.deepcopy(cfg)
    for path, value in overlay.items():
        if path not in FIELDS:
            continue
        *parents, key = path.split(".")
        node = cfg
        for part in parents:
            node = node.setdefault(part, {})
        node[key] = value
        if FIELDS[path][1] == "secret":
            node.pop(key + "_file", None)  # set in the interface: the file no longer counts
    return cfg


def load(path):
    cfg = copy.deepcopy(DEFAULTS)
    try:
        with open(path, "rb") as f:
            user = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f"configuration {path} not found") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"error in {path}: {e}") from None
    if "allgemein" in user or "modul" in user:
        raise ConfigError(f"{path} still uses the old Heimwaechter format. Convert it with: "
                          f"cyberhomeguard migrate")
    for section, values in user.items():
        if section not in cfg:
            raise ConfigError(f"unknown section [{section}] in {path}")
        if section != "module":
            for k in values:
                if k not in cfg[section]:
                    raise ConfigError(f"unknown setting '{k}' in [{section}]")
        cfg[section].update(values)
    if cfg["general"]["report"] not in REPORTS:
        raise ConfigError("report must be off, daily or weekly")
    if cfg["general"]["language"] not in LANGUAGES:
        raise ConfigError("language must be en, de or pl")
    if os.stat(path).st_mode & 0o004:
        print(f"Note: {path} is readable by everyone but contains credentials. Recommended: chmod 640")
    return cfg


# ---------------------------------------------------------------- converting a Heimwaechter configuration

_SECTIONS = {"allgemein": "general", "netz": "network", "web": "web", "erkennung": "detection", "modul": "module"}
_KEYS = {
    "general": {"daten": "data_dir", "lern_tage": "learn_days", "ziele_tage": "target_days",
                "verlauf_tage": "history_days", "bericht": "report"},
    "network": {"lokale_netze": "local_nets"},
    "web": {"lauschen": "listen", "port": "port", "adresse": "address"},
    "detection": {"tracker": "trackers"},
}
_MODULES = {"bedrohungen": "threats", "schnittstelle": "interface"}
_MODULE_KEYS = {
    "aktiv": "enabled", "benutzer": "user", "passwort": "password", "passwort_datei": "password_file",
    "klasse": "class", "paketlaenge": "snaplen", "schnittstelle": "interface", "verschluesselung": "encryption",
    "von": "from", "an": "to", "sammeln_s": "batch_s", "max_pro_stunde": "max_per_hour",
    "threatfox_schluessel": "threatfox_key", "netzbetreiber": "asn", "quellen": "sources", "lauschen": "listen",
    "listen_urls": "list_urls", "intervall_s": "interval_s", "geraet": "device", "modus": "mode",
}
_VALUES = {"report": {"aus": "off", "taeglich": "daily", "woechentlich": "weekly"},
           "encryption": {"keine": "none"}}


def convert_old(old):
    """Heimwaechter (German keys) -> CyberHomeGuard. Unknown keys are kept, so nothing gets lost."""
    new = {}
    for section, values in old.items():
        name = _SECTIONS.get(section, section)
        if name == "module":
            new[name] = {}
            for mod, mc in values.items():
                conv = {}
                for k, v in mc.items():
                    key = _MODULE_KEYS.get(k, k)
                    if key == "class" and isinstance(v, str):
                        v = v.replace("heimwaechter.", "cyberhomeguard.")
                    conv[key] = _VALUES.get(key, {}).get(v, v) if isinstance(v, str) else v
                new[name][_MODULES.get(mod, mod)] = conv
            continue
        keys = _KEYS.get(name, {})
        new[name] = {}
        for k, v in values.items():
            key = keys.get(k, k)
            new[name][key] = _VALUES.get(key, {}).get(v, v) if isinstance(v, str) else v
    if new.get("general", {}).get("data_dir") == "/var/lib/heimwaechter":
        new["general"]["data_dir"] = "/var/lib/cyberhomeguard"
    new.setdefault("general", {}).setdefault("language", "de")
    return new


def to_toml(cfg):
    """Minimal TOML writer for what this configuration contains (strings, numbers, booleans, lists)."""
    def val(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return repr(v)
        if isinstance(v, list):
            return "[" + ", ".join(val(x) for x in v) + "]"
        return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'

    out = ["# CyberHomeGuard configuration, converted from Heimwaechter. See config.example.toml for all options.", ""]
    for section, values in cfg.items():
        if section == "module":
            for mod, mc in values.items():
                out.append(f"[module.{mod}]")
                out += [f"{k} = {val(v)}" for k, v in mc.items()]
                out.append("")
            continue
        out.append(f"[{section}]")
        out += [f"{k} = {val(v)}" for k, v in values.items()]
        out.append("")
    return "\n".join(out)
