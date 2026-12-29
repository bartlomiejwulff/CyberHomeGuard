"""Guidance per rule: what it means, when it is harmless, what to do now.

The texts are in the translations: guide.<rule>.meaning, guide.<rule>.harmless, guide.<rule>.step1 ...
Placeholders: {ip} remote address, {port} remote port, {lport} port on the device, {name} target, {device}, {device_ip}.
Steps and commands with placeholders that are unknown for the finding are left out.
"""
import re

from .i18n import catalog, t

# Commands are the same in every language; only their titles are translated (cmd.<id>)
COMMANDS = {
    "find_linux": "sudo netstat -tunp | grep '{ip}'",
    "find_windows": "netstat -ano | findstr {ip}",
    "find_mac": "lsof -nP -i@{ip}",
    "watch": "sudo tcpdump -ni any host {ip}",
    "listen": "sudo netstat -tlnp | grep ':{lport} '",
    "syn_linux": "sudo ss -tnp state syn-sent",
    "syn_windows": "netstat -ano | findstr SYN_SENT",
    "port_linux": "sudo ss -tnp dport = :{port}",
    "port_windows": "netstat -ano | findstr :{port}",
}
GUIDE = {
    "threat": ["find_linux", "find_windows", "find_mac", "watch"],
    "residential_proxy": ["find_linux", "find_windows", "find_mac"],
    "suspicious_ip": ["find_linux", "find_windows", "listen", "watch"],
    "reachable": ["listen"],
    "malware_pattern": ["find_linux", "watch"],
    "cleartext_password": [],
    "wrong_protocol": ["find_linux", "watch"],
    "dns_tunnel": [],
    "random_names": [],
    "many_targets": [],
    "worm_port": ["find_linux", "find_windows"],
    "dns_bypass": [],
    "tracker": [],
    "upload": [],
    "threat_blocked": [],
    "cleartext_data": [],
    "new_device": [],
    "new_target": [],
    "new_software": [],
    "strict_list": [],
    "beacon": ["find_linux", "watch"],
    "certificate": [],
    "ip_without_dns": ["find_linux", "watch"],
    "scan": ["syn_linux", "syn_windows"],
    "password_guessing": ["listen", "watch"],
    "upload_new_target": [],
    "new_port": ["port_linux", "port_windows"],
}


def _steps(rule, lang):
    cat, out, i = catalog(lang), [], 1
    prefix = f"guide.{rule}" if rule in GUIDE else "guide.default"
    while f"{prefix}.step{i}" in cat or f"{prefix}.step{i}" in catalog("en"):
        out.append(cat.get(f"{prefix}.step{i}") or catalog("en")[f"{prefix}.step{i}"])  # raw, placeholders kept
        i += 1
    return out


def render(rule, values, lang):
    """Guidance for a rule, filled with the known values; lines with unknown placeholders are dropped."""
    def fill(text):
        if any(values.get(k) in (None, "") for k in re.findall(r"\{(\w+)\}", text)):
            return None
        return text.format(**values)

    known = rule in GUIDE
    return {"meaning": t(lang, f"guide.{rule}.meaning") if known else "",
            "harmless": t(lang, f"guide.{rule}.harmless") if known else "",
            "steps": [x for x in map(fill, _steps(rule, lang)) if x],
            "commands": [{"title": t(lang, f"cmd.{c}"), "command": cmd} for c in GUIDE.get(rule, [])
                         if (cmd := fill(COMMANDS[c]))]}


def first_step(rule, values, lang):
    s = render(rule, values, lang)["steps"]
    return s[0] if s else ""
