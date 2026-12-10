#!/usr/bin/env bash
# Step 3: public certificates and SSO signing keys.
#
#   - Certificate Transparency (crt.sh) lists every public certificate for your domains.
#     The hostnames go into ct-hostnames-<domain>.txt. The next run of Step 2 scans the ones that
#     resolve only to addresses inside SCAN_RANGES (while the domain is still in DOMAINS), at an
#     address where nmap found TLS services, and lists the rest in 02-network/hostnames-review.csv.
#     To scan a name outside SCAN_RANGES that you have permission for, add it to EXTRA_TLS_TARGETS.
#   - Each OpenID Connect issuer publishes its signing keys. Their algorithms go into the inventory.
#   - Each SAML identity provider publishes metadata with its signing certificates.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
need curl "Install curl."
need jq "Install jq."
OUT="$RESULTS_DIR/03-identity"
mkdir -p "$OUT"

for d in ${DOMAINS:-}; do
  log "Certificate Transparency lookup for $d"
  if curl -sSf --max-time 120 "https://crt.sh/?q=%25.${d}&output=json" -o "$OUT/crtsh-$d.json"; then
    jq -r '.[].name_value' "$OUT/crtsh-$d.json" | tr '[:upper:]' '[:lower:]' | sed 's/^\*\.//' | sort -u \
      > "$OUT/ct-hostnames-$d.txt"
    log "$(wc -l < "$OUT/ct-hostnames-$d.txt") hostnames in $OUT/ct-hostnames-$d.txt"
  else
    warn "crt.sh did not answer for $d. It is often busy; try again later."
  fi
done

for iss in ${OIDC_ISSUERS:-}; do
  iss="${iss%/}"
  log "SSO signing keys for $iss"
  jwks_uri=$(curl -sSf --max-time 30 "$iss/.well-known/openid-configuration" | jq -r .jwks_uri) \
    || { warn "No OpenID configuration at $iss"; continue; }
  jwks=$(curl -sSf --max-time 30 "$jwks_uri") || { warn "Could not fetch $jwks_uri"; continue; }
  jq -n --arg iss "$iss" --argjson jwks "$jwks" '{pqcinv: "jwks", issuer: $iss, jwks: $jwks}' \
    > "$OUT/jwks-$(safe_name "$iss").json"
done
for url in ${SAML_METADATA_URLS:-}; do
  log "SAML signing certificates from $url"
  curl -sSf --max-time 30 "$url" -o "$OUT/saml-$(safe_name "$url").xml" \
    || warn "Could not fetch SAML metadata from $url"
done

if [ -n "${DNS_DOMAINS:-${DOMAINS:-}}" ]; then
  "$(dirname "$0")/dns-crypto.sh"
fi
log "Step 3 done. Results are in $OUT"
