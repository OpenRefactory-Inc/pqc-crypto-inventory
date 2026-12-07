#!/usr/bin/env bash
# Step 5: record TLS and SSH handshakes with Zeek.
#
# Run this on a machine that receives mirrored traffic (a SPAN or mirror port).
# Leave it running for at least a week, then point ZEEK_LOG_DIR in config.env at the output.
#
#   sudo ./zeek-run.sh eth1 /var/lib/pqcinv-zeek
#
# Already running Zeek? Skip this script and set ZEEK_LOG_DIR to your existing log folder.
# Zeek only logs handshake details, never the content of the traffic.
set -euo pipefail
IFACE="${1:?usage: zeek-run.sh <interface> <log-dir>}"
LOGDIR="${2:?usage: zeek-run.sh <interface> <log-dir>}"
command -v zeek >/dev/null || { echo "Zeek is not installed. See https://zeek.org" >&2; exit 1; }
mkdir -p "$LOGDIR"
cd "$LOGDIR"
echo "Zeek is listening on $IFACE. Logs go to $LOGDIR. Press Ctrl-C to stop." >&2
exec zeek -i "$IFACE" LogAscii::use_json=T
