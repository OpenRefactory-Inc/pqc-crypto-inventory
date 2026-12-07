#!/usr/bin/env bash
# Optional extra: count real TLS handshakes per program on this server, using eBPF.
#
#   sudo ./ebpf-tls-trace.sh 300 > "$(hostname)-tls-trace.jsonl"    # watch for 5 minutes
#
# This only counts calls to SSL_do_handshake in OpenSSL's libssl. It does not read any data.
# Programs with their own TLS code (Go, Rust, Java) won't show up here.
# Needs root, bpftrace and a kernel with eBPF support.
set -euo pipefail
SECONDS_TO_RUN="${1:-60}"
command -v bpftrace >/dev/null || { echo "bpftrace is not installed." >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }

LIBSSL=$(ldconfig -p 2>/dev/null | awk '/libssl\.so\.[0-9]+ /{print $NF; exit}')
[ -n "$LIBSSL" ] || { echo "Could not find libssl on this system." >&2; exit 1; }
HOST="$(hostname -f 2>/dev/null || hostname)"
echo "Tracing TLS handshakes in $LIBSSL for $SECONDS_TO_RUN seconds..." >&2

bpftrace -q -e "uprobe:$LIBSSL:SSL_do_handshake { @[comm] = count(); }
                interval:s:$SECONDS_TO_RUN { exit(); }" 2>/dev/null |
  sed -nE 's/^@\[(.*)\]: ([0-9]+)$/\1 \2/p' |
  while read -r comm count; do
    printf '{"pqcinv":"host","host":"%s","type":"process_lib","process":"%s","lib":"%s (%s TLS handshakes traced)"}\n' \
      "$HOST" "$comm" "$(basename "$LIBSSL")" "$count"
  done
