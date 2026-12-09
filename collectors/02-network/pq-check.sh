#!/usr/bin/env bash
# Does each TLS service accept hybrid post-quantum key exchange (X25519MLKEM768)?
# And what does a default handshake negotiate?
#
#   ./pq-check.sh tls-targets.txt > pq-check.csv
#
# Needs OpenSSL 3.5 or newer. Set OPENSSL=/path/to/openssl if that is not the one on your PATH.
# Each handshake may take PQ_CHECK_TIMEOUT seconds (default 15).
#
# pq_hybrid_accepted is yes (the server agreed to X25519MLKEM768), no (the server refused it
# with a "no shared group" TLS alert, or finished the handshake with another key exchange) or
# unknown (no answer we can read: timed out, connection refused or reset, name not found, any
# other alert). pq_detail says why, in a few words. When the host could not be reached at all
# (timed out, connection refused, name not found), the default handshake is skipped and
# default_group is empty. default_group is the group the default handshake agreed on, such as
# X25519, prime256v1 for elliptic curve Diffie-Hellman on P-256, or DH-2048 for Diffie-Hellman
# with its key size. A Diffie-Hellman key OpenSSL finds too small to use gets a second
# handshake, DHE only at security level 0, only to read its size; default_detail then says so.
# Otherwise default_detail is empty.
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
LIMIT="${PQ_CHECK_TIMEOUT:-15}"

ver=$("$OPENSSL" version 2>/dev/null | awk '{print $2}')
major=${ver%%.*}; rest=${ver#*.}; minor=${rest%%.*}
if [ -z "$ver" ] || [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then
  echo "pq-check: $OPENSSL is version ${ver:-unknown}. OpenSSL 3.5 or newer is needed. Skipping." >&2
  exit 1
fi
need_time_limit
[[ "$LIMIT" =~ ^[0-9]+$ ]] && [ "$LIMIT" -gt 0 ] ||
  die "PQ_CHECK_TIMEOUT is '$LIMIT'. Set it to a whole number of seconds, such as 15."

# group_of: read the negotiated group from s_client output (<NULL> when nothing was agreed).
# Diffie-Hellman keeps its key size, "DH, 2048 bits" becoming DH-2048, as the size is what
# makes it weak or not. Elliptic curve Diffie-Hellman keeps its curve, "ECDH, prime256v1,
# 256 bits" becoming prime256v1, as the curve is what it is rated by. A curve OpenSSL has no name
# for ("ECDH, ?, 256 bits") stays ECDH. Other lines keep only the name before the first comma.
group_of() {
  grep -E 'Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key' | head -n 1 | cut -d: -f2- |
    sed -E -e 's/^ *//; s/^DH, ([0-9]+) bits$/DH-\1/; s/^ECDH, ([A-Za-z][A-Za-z0-9-]*),.*/\1/' \
      -e 's/,.*//; s/^<NULL>$//'
}

# alert_name NUMBER OUTPUT: the name OpenSSL gives the server's TLS alert, such as
# "unrecognized name" from "...:tlsv1 unrecognized name:...:SSL alert number 112".
alert_name() {
  local name
  name=$(sed -nE "s/.*:SSL routines:[^:]*:([^:]*):.*SSL alert number $1\$/\1/p" <<<"$2" | head -n 1 |
           sed -E 's/^(ssl\/tls|sslv3|tlsv1|tlsv13) //; s/^alert //; s/,//g')
  echo "${name:-number $1}"
}

# pq_result STATUS OUTPUT: print "yes|no|unknown,reason" for the hybrid-only handshake, from
# s_client's exit status and its stdout and stderr together. No means the server refused the
# hybrid group with an alert that says there is no shared group (handshake failure 40,
# illegal parameter 47, insufficient security 71), or finished the handshake with another key
# exchange (or picked one OpenSSL then refused: "dh key too small"). Anything else could be the
# network or the host, so it is unknown.
pq_result() {
  local status="$1" out="$2" alert
  alert=$(sed -nE 's/.*SSL alert number ([0-9]+).*/\1/p' <<<"$out" | head -n 1)
  if grep -q 'X25519MLKEM768' <<<"$out"; then echo "yes,"
  elif [ "$status" -eq 124 ]; then echo "unknown,timed out"
  elif [ -n "$alert" ]; then
    case "$alert" in
      40|47|71) echo "no,server refused" ;;
      *) echo "unknown,server alert: $(alert_name "$alert" "$out")" ;;
    esac
  elif grep -qi 'alert handshake failure' <<<"$out"; then echo "no,server refused"
  # OpenSSL 3 stops at a Diffie-Hellman key under 2048 bits: the server picked DHE, not the
  # hybrid group.
  elif grep -q 'dh key too small' <<<"$out"; then echo "no,server chose another key exchange"
  elif grep -qiE 'connection refused|errno=(61|111)$' <<<"$out"; then echo "unknown,connection refused"
  elif grep -qiE 'connection reset|errno=(54|104)$' <<<"$out"; then echo "unknown,connection reset"
  elif grep -qiE 'BIO_lookup|nodename nor servname|name or service not known' <<<"$out"; then
    echo "unknown,name not found"
  elif [ "$status" -eq 0 ] || grep -qE 'Cipher is [^(]' <<<"$out"; then
    echo "no,server chose another key exchange"   # e.g. TLS 1.2 with RSA or DHE key exchange
  else echo "unknown,no answer"
  fi
}

echo "target,pq_hybrid_accepted,default_group,pq_detail,default_detail"
while read -r t || [ -n "$t" ]; do
  [ -n "$t" ] || continue
  host="${t%:*}"
  out=$(with_time_limit "$LIMIT" "$OPENSSL" s_client -connect "$t" -servername "$host" \
          -groups X25519MLKEM768 </dev/null 2>&1)
  result=$(pq_result "$?" "$out")
  default=; default_detail=
  case "$result" in
    # Nothing to talk to: a second handshake would only cost another time limit.
    "unknown,timed out"|"unknown,connection refused"|"unknown,name not found") ;;
    *) # Keep stdout and stderr apart: stderr lines come back marked, and are split off.
       both=$({ with_time_limit "$LIMIT" "$OPENSSL" s_client -connect "$t" -servername "$host" \
                  </dev/null 2>&1 1>&3 3>&- | sed 's/^/pq-check-stderr: /'; } 3>&1)
       out=$(grep -v '^pq-check-stderr: ' <<<"$both")
       err=$(sed -n 's/^pq-check-stderr: //p' <<<"$both")
       default=$(group_of <<<"$out")
       # OpenSSL 3 stops at a Diffie-Hellman key under 2048 bits, printing "dh key too small" on
       # stderr and no size. Those are the weakest servers, so try once more at security level 0,
       # with DHE suites only (TLS 1.2, as TLS 1.3 suites ignore -cipher), only to read the size.
       if [ -z "$default" ] && grep -q 'dh key too small' <<<"$err"; then
         default=$(with_time_limit "$LIMIT" "$OPENSSL" s_client -connect "$t" -servername "$host" \
                     -no_tls1_3 -cipher 'kDHE:@SECLEVEL=0' </dev/null 2>/dev/null | group_of)
         case "$default" in
           DH-*) default_detail="client refused the key as too small; size read at security level 0" ;;
           *) default= ;;
         esac
       fi ;;
  esac
  echo "$t,${result%%,*},${default:-},${result#*,},$default_detail"
done < "$TARGETS"
