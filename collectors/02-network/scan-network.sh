#!/usr/bin/env bash
# Step 2: find every TLS and SSH service in your ranges and record what it supports.
#
#   1. nmap finds listening services and grabs certificates and SSH algorithms.
#   2. testssl.sh records TLS versions, key exchange groups and certificate details.
#   3. ssh-audit records SSH key exchange and host key algorithms.
#   4. pq-check.sh tests whether each TLS service accepts post-quantum key exchange.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
require_permission

need nmap "Install it from https://nmap.org or your package manager."
OUT="$RESULTS_DIR/02-network"
mkdir -p "$OUT/testssl" "$OUT/ssh-audit"

log "Discovering TLS and SSH services in: $SCAN_RANGES"
XML="$OUT/nmap-$(timestamp).xml"
# shellcheck disable=SC2086
nmap -sV --open -p "$SCAN_PORTS" --script ssl-cert,ssl-enum-ciphers,ssh2-enum-algos \
  -oX "$XML" $SCAN_RANGES >/dev/null
log "nmap results: $XML"

# Build target lists from the nmap results.
python3 -m pqcinv targets "$XML" --tls "$OUT/tls-targets.txt" --ssh "$OUT/ssh-targets.txt"
if [ -n "${EXTRA_TLS_TARGETS:-}" ] && [ -f "$EXTRA_TLS_TARGETS" ]; then
  grep -v '^\s*#' "$EXTRA_TLS_TARGETS" | grep -v '^\s*$' >> "$OUT/tls-targets.txt" || true
fi
sort -u -o "$OUT/tls-targets.txt" "$OUT/tls-targets.txt"
log "$(wc -l < "$OUT/tls-targets.txt") TLS targets, $(wc -l < "$OUT/ssh-targets.txt") SSH targets"

if have "$TESTSSL"; then
  while read -r t; do
    [ -n "$t" ] || continue
    log "testssl.sh $t"
    "$TESTSSL" --quiet --warnings off --protocols --fs --server-defaults --overwrite \
      --jsonfile "$OUT/testssl/$(safe_name "$t").json" "$t" >/dev/null 2>&1 \
      || warn "testssl.sh reported a problem with $t (results may be partial)"
  done < "$OUT/tls-targets.txt"
else
  warn "testssl.sh not found (set TESTSSL in config.env). Skipping the detailed TLS scan."
fi

if have ssh-audit; then
  while read -r t; do
    [ -n "$t" ] || continue
    host="${t%:*}"; port="${t##*:}"
    log "ssh-audit $t"
    # ssh-audit exits non-zero when it finds problems, which is expected.
    ssh-audit -j -p "$port" "$host" > "$OUT/ssh-audit/$(safe_name "$t").json" 2>/dev/null || true
  done < "$OUT/ssh-targets.txt"
else
  warn "ssh-audit not found (pip install ssh-audit). Skipping the detailed SSH scan."
fi

if ! "$(dirname "$0")/pq-check.sh" "$OUT/tls-targets.txt" > "$OUT/pq-check.csv"; then
  # Keep any rows it wrote before failing; drop a file with nothing beyond the header.
  if [ "$(wc -l < "$OUT/pq-check.csv")" -gt 1 ]; then
    warn "pq-check.sh failed (see above). Post-quantum results in pq-check.csv may be incomplete."
  else
    warn "pq-check.sh failed (see above). No post-quantum results."
    rm -f "$OUT/pq-check.csv"
  fi
fi
log "Step 2 done. Results are in $OUT"
