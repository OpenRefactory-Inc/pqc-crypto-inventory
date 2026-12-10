#!/usr/bin/env bash
# Which certificates does each TLS service send: its own, and the intermediates behind it?
#
#   ./cert-chain.sh tls-targets.txt <output folder>
#
# For each target, writes <output folder>/<target as a safe file name>.pem: a line
# "# cert-chain target: www.example.com:443" (and "# cert-chain address: 192.0.2.10" for a name
# pinned to an address, and "# cert-chain site name: shop.example.com" for a CDN's origin checked
# with the site's name, its file named for both), then every certificate the server sent, in the
# order sent, as PEM (openssl s_client -showcerts). The first is the server's own certificate; the build records the
# rest as intermediate certificates of the endpoint. A server that sends only its own certificate is
# not flagged (a certificate a root issued needs no intermediate); the report names its issuer.
#
# Targets are read as pq-check.sh reads them (tls_target, in common.sh): host:port, or a name
# pinned to an address ("www.example.com:443 192.0.2.1"), which connects to the address and sends
# the name as the site name (SNI); an address target sends no site name; a third field is the site
# name to send instead ("10.0.0.5:443 10.0.0.5 shop.example.com").
# Needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl if that is not the one on your PATH), so
# servers with post-quantum certificates answer too. Each handshake may take PQ_CHECK_TIMEOUT
# seconds (default 15), as in pq-check.sh. OpenSSL 3.5 offers post-quantum key exchange
# (X25519MLKEM768) by default, and some servers and load balancers drop or reset that larger offer;
# when the first try gets no certificate, the target is asked once more offering only classical
# groups (X25519, P-256, P-384), as pq-check.sh's classical try does. A target that still sends no
# certificate gets no file and a warning; the script still goes on.
set -uo pipefail

# Find the directory this script really lives in, following symlinks.
src="${BASH_SOURCE[0]}"
while [ -L "$src" ]; do
  dir="$(cd -P "$(dirname "$src")" && pwd)"
  src="$(readlink "$src")"
  case "$src" in /*) ;; *) src="$dir/$src" ;; esac
done
here="$(cd -P "$(dirname "$src")" && pwd)"
# shellcheck source=collectors/common.sh
. "$here/../common.sh" 2>/dev/null || {
  echo "cert-chain: cannot load $here/../common.sh. Run cert-chain.sh from its place in the collectors folder." >&2
  exit 1
}

TARGETS="${1:?usage: cert-chain.sh <file with host:port lines> <output folder>}"
OUTDIR="${2:?usage: cert-chain.sh <file with host:port lines> <output folder>}"
LIMIT="${PQ_CHECK_TIMEOUT:-15}"

openssl_35 cert-chain || exit 1
need_time_limit
[[ "$LIMIT" =~ ^[0-9]+$ ]] && [ "$LIMIT" -gt 0 ] ||
  die "PQ_CHECK_TIMEOUT is '$LIMIT'. Set it to a whole number of seconds, such as 15."
mkdir -p "$OUTDIR" || die "cannot create $OUTDIR"

# The certificates the target set by tls_target sends, as PEM; extra s_client options in "$@".
chain_of() {
  with_time_limit "$LIMIT" "$OPENSSL" s_client -showcerts -connect "$tls_connect" \
    ${tls_sni:+-servername "$tls_sni"} "$@" </dev/null 2>/dev/null |
    sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p'
}

while read -r t addr site _ || [ -n "$t" ]; do
  [ -n "$t" ] || continue
  tls_target "$t" "$addr" "$site"
  certs=$(chain_of)
  [ -n "$certs" ] || certs=$(chain_of -groups X25519:P-256:P-384)
  if [ -z "$certs" ]; then
    warn "cert-chain: no certificate from $t${addr:+ at $addr}${site:+ for $site}"
    continue
  fi
  {
    echo "# cert-chain target: $t"
    [ -z "$addr" ] || echo "# cert-chain address: $addr"
    [ -z "$site" ] || echo "# cert-chain site name: $site"
    echo "$certs"
  } > "$OUTDIR/$(safe_name "$t${site:+ $site}").pem"
done < "$TARGETS"
