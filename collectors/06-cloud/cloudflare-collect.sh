#!/usr/bin/env bash
# Step 6: read Cloudflare's settings for your zones. Read-only.
#
# For each zone the token can read (or each one named in CLOUDFLARE_ZONES), this writes
# cloudflare-<zone>.json with:
#   records                     the DNS records (type, name, content, proxied): a proxied record names a
#                               site behind Cloudflare and its origin
#   settings                    ssl (the SSL/TLS encryption mode: how Cloudflare connects to the origin),
#                               always_use_https, min_tls_version and tls_1_3
#   authenticated_origin_pulls  whether Cloudflare sends a client certificate to the origin
#   certificate_packs           the edge certificates and their signature algorithm and issuer
# A part the token can't read is null, with a warning.
#
# CLOUDFLARE_API_TOKEN must be a read-only API token with Zone Read, DNS Read, Zone Settings Read and
# SSL and Certificates Read. Set it in the environment rather than in config.env. It is sent to curl in
# a header file, never on the command line, and never written to the results.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
need curl "Install curl."
need jq "Install jq."
[ -n "${CLOUDFLARE_API_TOKEN:-}" ] || die "Set CLOUDFLARE_API_TOKEN to a read-only Cloudflare API token."
OUT="$RESULTS_DIR/06-cloud"
mkdir -p "$OUT"
API="https://api.cloudflare.com/client/v4"

HDR=$(mktemp)
trap 'rm -f "$HDR"' EXIT
chmod 600 "$HDR"
printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN" > "$HDR"

# cf PATH: the API's answer to GET PATH; fails when the call fails or the API says it didn't succeed.
cf() {
  local body
  body=$(curl -sS --max-time 30 -H "@$HDR" "$API$1" 2>/dev/null) || return 1
  jq -e '.success == true' >/dev/null 2>&1 <<<"$body" || return 1
  printf '%s\n' "$body"
}

# cf_all PATH PER_PAGE: the results of every page, as one JSON array.
cf_all() {
  local page=1 pages=1 all='[]' body sep='?'
  case "$1" in *\?*) sep='&' ;; esac
  while [ "$page" -le "$pages" ]; do
    body=$(cf "$1${sep}page=$page&per_page=$2") || return 1
    all=$(jq -n --argjson a "$all" --argjson b "$(jq '.result // []' <<<"$body")" '$a + $b')
    pages=$(jq '.result_info.total_pages // 1' <<<"$body")
    page=$((page + 1))
  done
  printf '%s\n' "$all"
}

zones=$(cf_all /zones 50) || die "Could not list Cloudflare zones. Check CLOUDFLARE_API_TOKEN and its Zone Read permission."
if [ -n "${CLOUDFLARE_ZONES:-}" ]; then
  zones=$(jq --arg want "$CLOUDFLARE_ZONES" '($want | split(" ") | map(select(. != ""))) as $w
                                            | [.[] | select(.name as $n | $w | index($n))]' <<<"$zones")
fi

while read -r id name; do
  [ -n "$id" ] || continue
  log "Cloudflare zone $name"
  records=$(cf_all "/zones/$id/dns_records" 5000 | jq '[.[] | {type, name, content, proxied}]') ||
    { warn "Could not read the DNS records of Cloudflare zone $name (needs DNS Read)."; records=null; }
  settings='{}'
  for s in ssl always_use_https min_tls_version tls_1_3; do
    v=$(cf "/zones/$id/settings/$s" | jq '.result.value') ||
      { warn "Could not read the $s setting of Cloudflare zone $name (needs Zone Settings Read)."; v=null; }
    settings=$(jq --arg k "$s" --argjson v "$v" '. + {($k): $v}' <<<"$settings")
  done
  [ "$(jq '[.[] | select(. != null)] | length' <<<"$settings")" -gt 0 ] || settings=null
  aop=$(cf "/zones/$id/origin_tls_client_auth/settings" | jq '.result.enabled // false') ||
    { warn "Could not read Authenticated Origin Pulls of Cloudflare zone $name (needs SSL and Certificates Read)."; aop=null; }
  packs=$(cf_all "/zones/$id/ssl/certificate_packs?status=all" 50 |
            jq '[.[] | {type, status, certificate_authority,
                        certificates: [.certificates[]? | {hosts, issuer, signature, expires_on, status}]}]') ||
    { warn "Could not read the edge certificates of Cloudflare zone $name (needs SSL and Certificates Read)."; packs=null; }
  jq -n --arg zone "$name" --argjson records "$records" --argjson settings "$settings" --argjson aop "$aop" \
        --argjson packs "$packs" \
    '{pqcinv: "cloudflare", zone: $zone, settings: $settings, authenticated_origin_pulls: $aop,
      records: $records, certificate_packs: $packs}' > "$OUT/cloudflare-$(safe_name "$name").json"
done < <(jq -r '.[] | "\(.id) \(.name)"' <<<"$zones")
log "Cloudflare done. Results are in $OUT"
