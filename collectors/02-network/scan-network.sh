#!/usr/bin/env bash
# Step 2: find every TLS and SSH service in your ranges and record what it supports.
#
#   1. nmap finds listening services and grabs certificates and SSH algorithms.
#      Website names are added as TLS targets: DOMAINS, plus the names Step 3 found in certificate
#      logs on its last run for the domains in DOMAINS (so run Step 3 once for those). Only names
#      whose every address is inside SCAN_RANGES are scanned, each pinned to the first of its
#      addresses (in the resolver's order) where nmap found TLS services, on every TLS port nmap
#      found there: the line "name:port address" in tls-targets.txt (IPv6 address unbracketed).
#      The scanners connect to that address and send the name as the site name (SNI), so DNS
#      can't send them outside SCAN_RANGES. The other names are listed, with their addresses and
#      why, in hostnames-review.csv (outside SCAN_RANGES, behind <CDN>, does not resolve, or no TLS
#      service found at its addresses). hostname-addresses.csv records the addresses of the scanned
#      names and, in scanned_ports, the ports scanned at the pinned address. SCAN_HOSTNAMES=no turns
#      this off. EXTRA_TLS_TARGETS are always scanned, unchecked and unpinned (as they resolve then).
#      cdn.csv lists the names, of both, behind a CDN in pqcinv/data/cdn.json, so the report marks
#      their results as the CDN's edge. The origins in CDN_ORIGINS, and those step 6 found on its last
#      run, inside SCAN_RANGES are scanned too; cdn-origins.csv says which.
#   2. testssl.sh records TLS versions, key exchange groups and certificate details.
#   3. ssh-audit records SSH key exchange and host key algorithms.
#   4. pq-check.sh tests whether each TLS service accepts post-quantum key exchange.
#   5. cert-chain.sh records the certificates each TLS service sends (its own and the intermediates
#      behind it) in chains/<target>.pem, connecting as pq-check.sh does, so the report can rate each
#      intermediate and name the issuer of a server that sends only its own. testssl.sh records them too,
#      but is optional.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
# pq-check.sh and cert-chain.sh run as their own processes and read these from the environment.
export OPENSSL PQ_CHECK_TIMEOUT
require_permission

need nmap "Install it from https://nmap.org or your package manager."
OUT="$RESULTS_DIR/02-network"
mkdir -p "$OUT/testssl" "$OUT/ssh-audit"

log "Discovering TLS and SSH services in: $SCAN_RANGES"
# One nmap run for the IPv4 ranges and one, with -6, for the IPv6 ones, as nmap skips IPv6 targets
# without it.
stamp=$(timestamp)
v4=$(ranges_of 4)
v6=$(ranges_of 6)
XMLS=()
for family in 4 6; do
  if [ "$family" = 4 ]; then ranges=$v4 six=() XML="$OUT/nmap-$stamp.xml"
  else ranges=$v6 six=(-6) XML="$OUT/nmap-$stamp-ipv6.xml"; fi
  # No IPv4 ranges: skip that run, unless there are none at all (an empty run still writes its file).
  if [ -z "$ranges" ] && { [ "$family" = 6 ] || [ -n "$v6" ]; }; then continue; fi
  # six is empty for the IPv4 run: ${six[@]+...} passes nothing then, which bash 3.2 (macOS) needs.
  # shellcheck disable=SC2086
  nmap ${six[@]+"${six[@]}"} -sV --open -p "$SCAN_PORTS" --script ssl-cert,ssl-enum-ciphers,ssh2-enum-algos \
    -oX "$XML" $ranges >/dev/null
  XMLS+=("$XML")
done
log "nmap results: ${XMLS[*]}"

# Build target lists from the nmap results.
python3 -m pqcinv targets "${XMLS[@]}" --tls "$OUT/tls-targets.txt" --ssh "$OUT/ssh-targets.txt"

# Website names: DOMAINS, plus the names step 3 found in certificate logs on its last run, for the
# domains now in DOMAINS. A name is scanned only if every address it resolves to is inside
# SCAN_RANGES, pinned to the first of them where nmap found TLS services (the addr:port lines
# written above), as "name:port address" for each TLS port there; the others go to
# hostnames-review.csv with their addresses and why, unscanned ("behind <CDN>" for a name behind a
# CDN the table in pqcinv/data/cdn.json knows). hostname-addresses.csv records each scanned name's
# addresses and the ports scanned at the pinned one, so the report can line up a name with its
# addresses. cdn.csv lists the names behind a CDN, of these and of EXTRA_TLS_TARGETS, so the report
# can mark their results as the CDN's edge. CDN_ORIGINS ("site origin:port" lines) names the servers
# behind CDN-fronted sites, and step 6's last run names more (CloudFront and Cloudflare): an origin
# inside SCAN_RANGES is scanned as its own target (a name pinned as above), sending the site's name as
# the CDN does ("origin:port address site"), and cdn-origins.csv says for each whether it is scanned
# and why not.
rm -f "$OUT/hostname-targets.txt" "$OUT/hostname-addresses.csv" "$OUT/hostnames-review.csv" "$OUT/cdn.csv" \
  "$OUT/cdn-origins.csv"
args=()
if [ "${SCAN_HOSTNAMES:-yes}" != no ]; then
  ct_files=()
  for d in ${DOMAINS:-}; do
    f="$RESULTS_DIR/03-identity/ct-hostnames-$d.txt"
    [ -f "$f" ] && ct_files+=("$f")
  done
  if [ "${#ct_files[@]}" -gt 0 ]; then
    log "Adding website names from DOMAINS and from the certificate log names of the last run of step 3 (${#ct_files[@]} files in $RESULTS_DIR/03-identity)"
  else
    log "Adding website names from DOMAINS. Run step 3 once to add the names in certificate logs too; step 2 uses those from step 3's last run."
  fi
  args+=(--domains "${DOMAINS:-}" --map "$OUT/hostname-addresses.csv" --review "$OUT/hostnames-review.csv" ${ct_files[@]+"${ct_files[@]}"})
fi
if [ -n "${EXTRA_TLS_TARGETS:-}" ] && [ -f "$EXTRA_TLS_TARGETS" ]; then
  args+=(--extra "$EXTRA_TLS_TARGETS")
fi
origins=()
if [ -n "${CDN_ORIGINS:-}" ]; then
  if [ -f "$CDN_ORIGINS" ]; then
    origins+=(--origins "$CDN_ORIGINS")
  else
    warn "CDN_ORIGINS file $CDN_ORIGINS not found. Only the origins step 6 found are scanned."
  fi
fi
# The origins step 6 found on its last run (CloudFront and Cloudflare), checked as CDN_ORIGINS lines
# are; a site listed in CDN_ORIGINS keeps what is listed there. Run step 6 once for these.
if [ -d "$RESULTS_DIR/06-cloud" ]; then
  log "Adding the CDN origins step 6 found on its last run ($RESULTS_DIR/06-cloud)"
  origins+=(--cloud "$RESULTS_DIR/06-cloud")
fi
if [ "${#origins[@]}" -gt 0 ]; then
  args+=("${origins[@]}" --origins-out "$OUT/cdn-origins.csv" --map "$OUT/hostname-addresses.csv")
fi
if [ "${#args[@]}" -gt 0 ]; then
  if python3 -m pqcinv hostnames --ranges "${SCAN_RANGES:-}" --found "$OUT/tls-targets.txt" \
       --targets "$OUT/hostname-targets.txt" --cdn "$OUT/cdn.csv" "${args[@]}"; then
    cat "$OUT/hostname-targets.txt" >> "$OUT/tls-targets.txt"
  else
    warn "Could not check the website names, CDNs and CDN origins. Scanning addresses only."
  fi
  rm -f "$OUT/hostname-targets.txt"
fi
# Targets you list yourself are always scanned, whatever they resolve to.
if [ -n "${EXTRA_TLS_TARGETS:-}" ] && [ -f "$EXTRA_TLS_TARGETS" ]; then
  grep -v '^\s*#' "$EXTRA_TLS_TARGETS" | grep -v '^\s*$' >> "$OUT/tls-targets.txt" || true
fi
# One line per target (the first field) and site name to send (the third, for a CDN's origin), sorted.
# A target listed both pinned to an address and not keeps its first pinned line.
awk 'NF { k = $1 " " $3; if (!(k in keep) || (NF > 1 && !(k in pinned))) keep[k] = $0; if (NF > 1) pinned[k] = 1 }
     END { for (t in keep) print keep[t] }' "$OUT/tls-targets.txt" | LC_ALL=C sort > "$OUT/tls-targets.tmp"
mv "$OUT/tls-targets.tmp" "$OUT/tls-targets.txt"
log "$(wc -l < "$OUT/tls-targets.txt") TLS targets, $(wc -l < "$OUT/ssh-targets.txt") SSH targets"

if have "$TESTSSL"; then
  sites_skipped=0 edges_skipped=0 edges_done="|"
  while read -r t addr site _; do
    [ -n "$t" ] || continue
    # A CDN's origin checked with a site's name: a server's TLS versions, groups and ciphers don't
    # depend on the name, and testssl.sh checks the origin itself (always a target, as nmap found
    # it), so it isn't run again per site name; cert-chain.sh and pq-check.sh still check each name.
    # TESTSSL_EACH_SITE=yes runs it per site name too, for a server that sets TLS versions per site.
    if [ -n "$site" ] && [ "${TESTSSL_EACH_SITE:-no}" != yes ]; then
      sites_skipped=$((sites_skipped + 1))
      continue
    fi
    # A name on a CDN's edge (in cdn.csv): the edge applies TLS settings per zone, not per name, so
    # testssl.sh checks the first name of each CDN, zone (the longest domain in DOMAINS the name falls
    # under) and port; a name under none of DOMAINS is always checked. TESTSSL_EACH_SITE=yes checks each.
    if [ -z "$site" ] && [ "${TESTSSL_EACH_SITE:-no}" != yes ] && [ -f "$OUT/cdn.csv" ]; then
      host="${t%:*}"
      cdn=$(awk -F, -v n="$host" 'NR > 1 && $1 == n { print $2; exit }' "$OUT/cdn.csv")
      zone=""
      for d in ${DOMAINS:-}; do
        case "$host" in "$d" | *."$d") [ "${#d}" -le "${#zone}" ] || zone=$d ;; esac
      done
      if [ -n "$cdn" ] && [ -n "$zone" ]; then
        key="$cdn;$zone;${t##*:}"
        case "$edges_done" in *"|$key|"*) edges_skipped=$((edges_skipped + 1)); continue ;; esac
        edges_done="$edges_done$key|"
      fi
    fi
    # A name pinned to an address: testssl.sh connects to that address (--ip; an IPv6 address in
    # brackets, with -6) and still sends the name as the site name. The JSON file is named for
    # name:port, as for any target. testssl.sh sends the name it is given, so a CDN's origin checked
    # with a site's name is given site:port, and its file is then filed under the origin.
    case "$addr" in
      "") pin=() ;;
      *:*) pin=(-6 "--ip=[$addr]") ;;
      *) pin=("--ip=$addr") ;;
    esac
    json="$OUT/testssl/$(safe_name "$t${site:+ $site}").json"
    uri="$t"; [ -z "$site" ] || uri="$site:${t##*:}"
    log "testssl.sh $t${addr:+ at $addr}${site:+ for $site}"
    "$TESTSSL" --quiet --warnings off --protocols --fs --server-defaults --overwrite ${pin[@]+"${pin[@]}"} \
      --jsonfile "$json" "$uri" >/dev/null 2>&1 \
      || warn "testssl.sh reported a problem with $t (results may be partial)"
    if [ -n "$site" ] && [ -f "$json" ]; then
      origin="${t%:*}"; origin="${origin#[}"; origin="${origin%]}"
      python3 -m pqcinv testssl-site "$json" --asset "$origin" --site "$site" ||
        warn "Could not file the testssl.sh results for $site under its origin $t."
    fi
  done < "$OUT/tls-targets.txt"
  if [ "$sites_skipped" -gt 0 ]; then
    log "testssl.sh checked each CDN origin once, not again for its $sites_skipped site names (set TESTSSL_EACH_SITE=yes for that)"
  fi
  if [ "$edges_skipped" -gt 0 ]; then
    log "testssl.sh checked each CDN's edge once per zone and port, not again for $edges_skipped more names there (set TESTSSL_EACH_SITE=yes for that)"
  fi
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
rm -rf "$OUT/chains"
if ! "$(dirname "$0")/cert-chain.sh" "$OUT/tls-targets.txt" "$OUT/chains"; then
  warn "cert-chain.sh failed (see above). The certificate chains may be missing or incomplete."
fi
log "Step 2 done. Results are in $OUT"
