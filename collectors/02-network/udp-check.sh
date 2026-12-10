#!/usr/bin/env bash
# Step 2 (UDP): VPNs and QUIC, which a TCP scan never sees.
#
#   - IKEv2 VPNs (UDP 500): ike-probe.py asks which key exchange groups each server accepts.
#   - IKEv1 (deprecated): if ike-scan is installed, checks whether old IKEv1 handshakes still work.
#   - QUIC / HTTP/3 (UDP 443): looks for an "Alt-Svc: h3" header on each web host.
#     QUIC uses TLS 1.3, so its key exchange groups usually match what Step 2 found over TCP.
#
# IKE_TARGETS lists your VPN gateways. If it's empty and you run as root with nmap installed,
# the script finds them with a UDP scan of SCAN_RANGES (slow on big ranges).
# WireGuard can't be seen from the network at all: it never answers unauthenticated packets.
# The host collector (Step 4) reads WireGuard and strongSwan settings instead.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
require_permission
OUT="$RESULTS_DIR/02-network"
mkdir -p "$OUT"
HERE="$(cd "$(dirname "$0")" && pwd)"

targets="${IKE_TARGETS:-}"
if [ -z "$targets" ] && [ -n "${SCAN_RANGES:-}" ] && [ "$(id -u)" = 0 ] && have nmap; then
  log "Looking for IKE VPN gateways on UDP 500 in $SCAN_RANGES"
  # One run for the IPv4 ranges and one, with -6, for the IPv6 ones (ranges_of in common.sh).
  v4=$(ranges_of 4) v6=$(ranges_of 6)
  # shellcheck disable=SC2086
  { if [ -n "$v4" ]; then nmap -sU -p 500 --open -n -oG - $v4 2>/dev/null; fi
    if [ -n "$v6" ]; then nmap -6 -sU -p 500 --open -n -oG - $v6 2>/dev/null; fi; } \
    | awk '/500\/open/ {print $2}' > "$OUT/ike-targets.txt" || true
  targets=$(tr '\n' ' ' < "$OUT/ike-targets.txt")
fi

: > "$OUT/ike.jsonl"
for t in $targets; do
  log "IKEv2 key exchange groups on $t"
  python3 "$HERE/ike-probe.py" "$t" >> "$OUT/ike.jsonl" || warn "IKE probe failed for $t"
  if have ike-scan; then
    if ike-scan --sport=0 "$t" 2>/dev/null | grep -q "Handshake returned"; then
      jq -nc --arg t "$t" '{pqcinv: "ike", target: $t, port: 500, version: "IKEv1", result: "accepted",
        detail: "IKEv1 Main Mode handshake accepted"}' >> "$OUT/ike.jsonl"
    fi
  fi
done
[ -n "$targets" ] || log "No IKE targets. Set IKE_TARGETS to check your VPN gateways."

: > "$OUT/quic.jsonl"
quic_hosts="${QUIC_TARGETS:-}"
if [ -z "$quic_hosts" ]; then
  # The first field of each line: a name may be followed by an address it is pinned to.
  [ -n "${EXTRA_TLS_TARGETS:-}" ] && [ -f "$EXTRA_TLS_TARGETS" ] &&
    quic_hosts=$(awk '!/^[[:space:]]*#/ && NF { print $1 }' "$EXTRA_TLS_TARGETS" | tr '\n' ' ')
  quic_hosts="$quic_hosts ${DOMAINS:-}"
fi
for h in $quic_hosts; do
  host="${h%%:*}"
  alt=$(curl -sSI --max-time 10 "https://$host/" 2>/dev/null | tr -d '\r' | grep -i '^alt-svc:' | head -1 || true)
  if printf '%s' "$alt" | grep -qi 'h3'; then
    jq -nc --arg t "$host" --arg a "${alt#*: }" '{pqcinv: "quic", target: $t, port: 443, alt_svc: $a}' \
      >> "$OUT/quic.jsonl"
  fi
done
log "UDP checks done. Results are in $OUT"
