#!/bin/sh
# Everything is set in the web interface; the file only says where the data is.
set -eu
umask 077
[ -e "$CYBERHOMEGUARD_CONFIG" ] || printf '[general]\ndata_dir = "/data"\n' > "$CYBERHOMEGUARD_CONFIG"
exec python3 -m cyberhomeguard "$@"
