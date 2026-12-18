import copy
import os
import tomllib

DEFAULTS = {
    "general": {"data_dir": "/var/lib/cyberhomeguard", "learn_days": 14, "target_days": 90, "history_days": 365,
                "report": "weekly", "language": "en"},
    "network": {"local_nets": []},
    "web": {"listen": "0.0.0.0", "port": 8090, "address": ""},
    "detection": {"trackers": []},
    "module": {"threats": {"enabled": True}},
}
REPORTS = ("off", "daily", "weekly")
LANGUAGES = ("en", "de", "pl")


class ConfigError(Exception):
    pass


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
