#!/bin/sh
# Installs or updates CyberHomeGuard. Configuration and data are kept when updating.
# An existing Heimwaechter installation (the predecessor) is taken over automatically.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Please run as root."; exit 1; }
if command -v apt-get >/dev/null; then
  if ! command -v python3 >/dev/null || ! command -v ip >/dev/null; then
    apt-get update -q && apt-get install -y python3 iproute2 || true
  fi
fi
command -v ip >/dev/null || echo "Note: without 'ip' (package iproute2) IPv6 addresses are harder to map to devices."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or newer is required (Debian 12/13)."; exit 1; }

id cyberhomeguard >/dev/null 2>&1 || useradd --system --home-dir /var/lib/cyberhomeguard --shell /usr/sbin/nologin cyberhomeguard
install -d -o root -g cyberhomeguard -m 750 /etc/cyberhomeguard
install -d /opt/cyberhomeguard
rm -rf /opt/cyberhomeguard/cyberhomeguard
cp -R cyberhomeguard /opt/cyberhomeguard/

migrated=""
if [ -e /etc/heimwaechter/config.toml ] && [ ! -e /etc/cyberhomeguard/config.toml ]; then
  echo "Heimwaechter found, taking over configuration and data ..."
  if [ -d /run/systemd/system ]; then systemctl stop heimwaechter 2>/dev/null || true; fi
  PYTHONPATH=/opt/cyberhomeguard python3 -m cyberhomeguard migrate \
    --old-config /etc/heimwaechter/config.toml -c /etc/cyberhomeguard/config.toml
  chgrp cyberhomeguard /etc/cyberhomeguard/config.toml
  if [ -d /run/systemd/system ]; then systemctl disable heimwaechter 2>/dev/null || true; fi
  migrated=1
fi
install -d -o cyberhomeguard -g cyberhomeguard -m 700 /var/lib/cyberhomeguard
chown -R cyberhomeguard:cyberhomeguard /var/lib/cyberhomeguard
[ -e /etc/cyberhomeguard/config.toml ] || install -o root -g cyberhomeguard -m 640 config.example.toml /etc/cyberhomeguard/config.toml

cat > /usr/local/bin/cyberhomeguard <<'SH'
#!/bin/sh
cd /
export PYTHONPATH=/opt/cyberhomeguard
if [ "${1:-}" = config ]; then  # edit, check, restart
  [ "$(id -u)" = 0 ] || { echo "Please run as root."; exit 1; }
  "${EDITOR:-nano}" /etc/cyberhomeguard/config.toml
  "$0" check || { echo "Not restarted, please fix the error first."; exit 1; }
  systemctl restart cyberhomeguard && echo "Restarted."
  exit
fi
if [ "$(id -u)" = 0 ]; then exec runuser -u cyberhomeguard -- python3 -m cyberhomeguard "$@"; fi
exec python3 -m cyberhomeguard "$@"
SH
chmod 755 /usr/local/bin/cyberhomeguard

if [ -d /run/systemd/system ]; then
  install -m 644 cyberhomeguard.service /etc/systemd/system/
  systemctl daemon-reload
  if [ -n "$migrated" ]; then
    systemctl enable --now cyberhomeguard
    cat <<'TXT'
Heimwaechter was taken over and CyberHomeGuard is running. The web interface uses the same port and password.
The old installation is stopped and disabled but still there. Once everything works, remove it with:
  rm -rf /opt/heimwaechter /etc/heimwaechter /var/lib/heimwaechter /usr/local/bin/heimwaechter \
         /etc/systemd/system/heimwaechter.service && userdel heimwaechter && systemctl daemon-reload
TXT
    exit 0
  fi
  if systemctl is-active --quiet cyberhomeguard; then systemctl restart cyberhomeguard; echo "Updated and restarted."; exit 0; fi
fi
cat <<'TXT'
Installed. Next steps:
  1. nano /etc/cyberhomeguard/config.toml        enter credentials (later: cyberhomeguard config)
  2. cyberhomeguard test-fritzbox                check what your FRITZ!Box delivers
  3. cyberhomeguard password                     set the password for the web interface
  4. systemctl enable --now cyberhomeguard       start, then open http://<IP>:8090
TXT
