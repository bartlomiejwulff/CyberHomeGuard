#!/bin/sh
# Removes CyberHomeGuard from this computer. Asks before it deletes settings and recordings.
#   --keep    keep settings and recordings without asking
#   --purge   delete them without asking
set -eu
[ "$(id -u)" = 0 ] || { echo "Please run as root."; exit 1; }
data=ask
for a in "$@"; do
  case "$a" in
    --keep) data=keep ;;
    --purge) data=purge ;;
    *) echo "Usage: sudo ./uninstall.sh [--keep | --purge]"; exit 2 ;;
  esac
done

if [ "$data" = ask ]; then
  echo "This removes CyberHomeGuard from this computer."
  echo "Settings and recordings are in /etc/cyberhomeguard and /var/lib/cyberhomeguard."
  printf 'Delete them too? They cannot be restored. [y/N, q = cancel] '
  read -r answer || answer=q
  case "$answer" in
    y|Y|yes|j|J|ja|t|T|tak) data=purge ;;
    q|Q) echo "Nothing was changed."; exit 1 ;;
    *) data=keep ;;
  esac
fi

if [ -d /run/systemd/system ]; then systemctl disable --now cyberhomeguard 2>/dev/null || true; fi
if [ -x /usr/local/bin/cyberhomeguard ] && [ -e /etc/cyberhomeguard/config.toml ]; then
  # otherwise blocked devices would stay without internet, with nothing left to release them
  /usr/local/bin/cyberhomeguard release || {
    echo "Not all blocks could be released; see above. Please check in the FRITZ!Box and in AdGuard whether something"
    echo "is still blocked. Settings and recordings are kept for now."
    data=keep
  }
fi

rm -f /etc/systemd/system/cyberhomeguard.service /usr/local/bin/cyberhomeguard
rm -rf /opt/cyberhomeguard
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
if [ "$data" = purge ]; then
  rm -rf /etc/cyberhomeguard /var/lib/cyberhomeguard
  userdel cyberhomeguard 2>/dev/null || true
  echo "CyberHomeGuard, its settings and its recordings are removed."
else
  echo "CyberHomeGuard is removed. Settings and recordings are still in /etc/cyberhomeguard and /var/lib/cyberhomeguard;"
  echo "./install.sh uses them again, sudo ./uninstall.sh --purge deletes them."
fi
echo "You can delete this folder now. Did you enter the block list in the FRITZ!Box (DNS filter) or create a user"
echo "for CyberHomeGuard there? If you no longer need them, remove them in the FRITZ!Box."
