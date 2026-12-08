#!/usr/bin/env bash
# Does each TLS service accept hybrid post-quantum key exchange (X25519MLKEM768)?
# And what does a default handshake negotiate?
#
#   ./pq-check.sh tls-targets.txt > pq-check.csv
#
# Needs OpenSSL 3.5 or newer. Set OPENSSL=/path/to/openssl if that is not the one on your PATH.
set -uo pipefail

# Find the directory this script really lives in, following symlinks
# (readlink -f is missing on older macOS, so follow one link at a time).
src="${BASH_SOURCE[0]}"
while [ -L "$src" ]; do
  dir="$(cd -P "$(dirname "$src")" && pwd)"
  src="$(readlink "$src")"
  case "$src" in /*) ;; *) src="$dir/$src" ;; esac
done
here="$(cd -P "$(dirname "$src")" && pwd)"
# shellcheck source=collectors/common.sh
. "$here/../common.sh" 2>/dev/null || {
  echo "pq-check: cannot load $here/../common.sh. Run pq-check.sh from its place in the collectors folder." >&2
  exit 1
}

OPENSSL="${OPENSSL:-openssl}"
TARGETS="${1:?usage: pq-check.sh <file with host:port lines>}"

ver=$("$OPENSSL" version 2>/dev/null | awk '{print $2}')
major=${ver%%.*}; rest=${ver#*.}; minor=${rest%%.*}
if [ -z "$ver" ] || [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then
  echo "pq-check: $OPENSSL is version ${ver:-unknown}. OpenSSL 3.5 or newer is needed. Skipping." >&2
  exit 1
fi
need_time_limit

group_of() {  # read the negotiated group from s_client output
  grep -E 'Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key' | head -n 1 | cut -d: -f2- |
    sed -E 's/^ *//; s/,.*//'
}

echo "target,pq_hybrid_accepted,default_group"
while read -r t || [ -n "$t" ]; do
  [ -n "$t" ] || continue
  host="${t%:*}"
  pq=no
  if with_time_limit 15 "$OPENSSL" s_client -connect "$t" -servername "$host" -groups X25519MLKEM768 \
       </dev/null 2>/dev/null | grep -q 'X25519MLKEM768'; then
    pq=yes
  fi
  default=$(with_time_limit 15 "$OPENSSL" s_client -connect "$t" -servername "$host" </dev/null 2>/dev/null | group_of)
  echo "$t,$pq,${default:-}"
done < "$TARGETS"
