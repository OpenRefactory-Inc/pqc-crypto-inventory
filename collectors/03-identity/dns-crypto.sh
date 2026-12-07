#!/usr/bin/env bash
# Step 3: cryptography published in DNS. Read-only public lookups; nothing is scanned.
#
#   - DNSSEC signing keys (DNSKEY). Algorithm 13 is ECDSA P-256, the most common choice.
#   - DKIM email signing keys (TXT at <selector>._domainkey.<domain>). Many are still RSA-1024.
#     DNS has no way to list selectors, so we try common ones plus DKIM_SELECTORS.
#     Find yours in the "s=" field of the DKIM-Signature header of an email you sent.
#   - HTTPS records: an "ech=" key for Encrypted Client Hello, and "h3" meaning QUIC is offered.
#
# Needs dig (BIND tools). Uses your normal resolver, or DNS_SERVER / DNS_PORT if set.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
need dig "Install dig (package dnsutils or bind-utils)."
need jq "Install jq."
OUT="$RESULTS_DIR/03-identity"
mkdir -p "$OUT"

DEFAULT_SELECTORS="default dkim mail selector1 selector2 google k1 k2 k3 s1 s2 smtp mx \
fm1 fm2 fm3 protonmail protonmail2 protonmail3 mandrill everlytickey1 zendesk1 zendesk2 \
pm mailjet sendgrid s1024 s2048 key1 key2"
SELECTORS="${DKIM_SELECTORS:-} $DEFAULT_SELECTORS"

q() {   # q <name> <type>: one answer per line, TXT strings joined
  local args=(+short +time=5 +tries=2)
  [ -n "${DNS_SERVER:-}" ] && args+=("@$DNS_SERVER")
  [ -n "${DNS_PORT:-}" ] && args+=(-p "$DNS_PORT")
  dig "${args[@]}" "$1" "$2" 2>/dev/null | grep -v '^;' || true
}
txt_join() { sed -e 's/" "//g' -e 's/^"//' -e 's/"$//'; }

for d in ${DNS_DOMAINS:-${DOMAINS:-}}; do
  log "DNS crypto for $d"
  dnskey=$(q "$d" DNSKEY | jq -R . | jq -s .)
  https=$( { q "$d" HTTPS; q "www.$d" HTTPS | sed "s/^/www: /"; } | jq -R . | jq -s .)
  dkim='[]'
  for s in $SELECTORS; do
    t=$(q "$s._domainkey.$d" TXT | txt_join | grep -i 'p=' | head -1 || true)
    [ -n "$t" ] && dkim=$(jq --arg s "$s" --arg t "$t" '. + [{selector: $s, txt: $t}]' <<<"$dkim")
  done
  jq -n --arg d "$d" --argjson k "$dnskey" --argjson h "$https" --argjson m "$dkim" \
    '{pqcinv: "dns", domain: $d, dnskey: $k, https: $h, dkim: $m}' > "$OUT/dns-$(safe_name "$d").json"
  log "  $(jq length <<<"$dnskey") DNSSEC keys, $(jq length <<<"$dkim") DKIM keys, $(jq length <<<"$https") HTTPS records"
done
log "DNS lookups done. Results are in $OUT"
