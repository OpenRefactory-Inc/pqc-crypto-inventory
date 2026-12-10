#!/usr/bin/env bash
# Does each TLS service accept post-quantum key exchange, with any post-quantum group this
# OpenSSL can offer? And what does a default handshake negotiate?
#
#   ./pq-check.sh tls-targets.txt > pq-check.csv
#
# Needs OpenSSL 3.5 or newer. Set OPENSSL=/path/to/openssl if that is not the one on your PATH.
# Each handshake may take PQ_CHECK_TIMEOUT seconds (default 15).
# Targets are host:port, one per line: a name (www.example.com:443), an IPv4 address
# (192.0.2.1:443) or a bracketed IPv6 address ([2001:db8::1]:443). A name may be pinned to an
# address with a second field: "www.example.com:443 192.0.2.1" or "www.example.com:443 2001:db8::1"
# (the IPv6 address unbracketed; brackets are accepted too). Then every handshake connects to that
# address, not to whatever the name resolves to now, and the target column still says
# www.example.com:443. Every handshake sends a name as the site name (SNI); an address gets no
# site name, as the protocol forbids one.
#
# The post-quantum groups are those "openssl list -tls-groups -tls1_3" names that the classifier
# rates post-quantum (python3 -m pqcinv pq-groups), so groups new OpenSSL versions add are tried
# too. The order: X25519MLKEM768 first, as browsers use it; then the other hybrids, in OpenSSL's
# order; then pure ML-KEM, strongest first (with 3.6: X25519MLKEM768, SecP256r1MLKEM768,
# SecP384r1MLKEM1024, MLKEM1024, MLKEM768, MLKEM512). If the list can't be read, a warning goes
# to stderr and only X25519MLKEM768 is offered. Each handshake offers one group, until the server
# accepts one, so pq_group is the first group in that order the server accepted.
#
# pq_hybrid_accepted is yes (the server agreed to the group in pq_group), no (the server refused
# every group, or finished the handshake with another key exchange, which only TLS 1.2 can do) or
# unknown (none accepted, and a try got no answer we can read). A group is refused by a "no
# shared group" TLS alert (handshake failure, illegal parameter, insufficient security), or by any
# other TLS alert once some group got one: the server answers TLS and rejects the offer. Unclear
# are: timed out, connection refused or reset, name not found, no answer, and other alerts when
# no group got a "no shared group" alert.
# The column keeps its old name, though pq_group may be pure ML-KEM, not a hybrid.
# pq_detail says why, in a few words: for no, "refused every post-quantum group OpenSSL 3.6.3
# could offer (6)" (or "refused X25519MLKEM768; could not read OpenSSL's group list") or "server
# chose another key exchange"; for unknown, the first unclear answer.
# When the first try gets connection refused or name not found, the remaining groups and the
# default handshake are skipped and default_group is empty. A time out on the first try skips them
# too, but not the classical try below. After the server has answered, a later time out stops the
# tries but not the default handshake.
# Some servers, or an old load balancer or firewall in front of them, drop or reset a connection
# whose first message is as large as a post-quantum offer, or answer it with a TLS alert. So when
# X25519MLKEM768 got no answer (timed out, reset, no answer) or an alert that does not mean "no
# shared group", and the default handshake agreed on no group, one more handshake offers only
# X25519, P-256 and P-384, read as the default handshake is (RSA-N, or a too small Diffie-Hellman
# key's size). A host that never answers thus costs two time limits.
# If X25519MLKEM768 timed out, the default handshake was skipped, and one time out alone could be
# a lost packet: so when the classical offer works, the post-quantum groups are offered once more,
# as above (a host that drops only post-quantum offers costs three time limits). If the server
# now accepts one or refuses them, the result is that normal yes or no, with default_group the
# classical group and breaks_on_pq blank. If X25519MLKEM768 again gets no answer, or the first
# answer was a reset, no answer or an alert (not a time out), the server breaks: breaks_on_pq is yes,
# default_group is the classical group and default_detail says it was agreed only without a
# post-quantum offer (and, for a too small Diffie-Hellman key, that too); pq_hybrid_accepted stays
# yes if a smaller post-quantum offer was accepted, and is otherwise no, with pq_detail "breaks
# when offered post-quantum key exchange". If the classical try fails too, the host is unknown, as
# before. breaks_on_pq is blank otherwise.
# default_group is the group the default handshake agreed on, such as
# X25519, prime256v1 for elliptic curve Diffie-Hellman on P-256, DH-2048 for Diffie-Hellman
# with its key size, or RSA-2048 for RSA key exchange (TLS 1.2 or older, when "openssl ciphers
# -v" gives the agreed cipher Kx=RSA) with the server's key size. A Diffie-Hellman key OpenSSL
# finds too small to use gets a second handshake, DHE only at security level 0, only to read its
# size; default_detail then says so.
# Otherwise default_detail is empty, unless the server breaks on post-quantum offers (above).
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

# rsa_kx_of: read s_client output of a TLS 1.2 or older handshake (TLSv1.2, TLSv1.1, TLSv1,
# SSLv3) with no group line, and print RSA-N (from "Server public key is N bit") when the agreed
# cipher's key exchange is RSA, which "openssl ciphers -v" shows as Kx=RSA. The lookup is at
# security level 0, so local settings can't hide a legacy cipher; its exit status is ignored, as
# the listed line is what counts. Print nothing otherwise.
rsa_kx_of() {
  local out cipher bits list
  out=$(cat)
  cipher=$(sed -nE 's/^New, (TLSv1(\.[12])?|SSLv3), Cipher is ([^ ]+)$/\3/p' <<<"$out" | head -n 1)
  bits=$(sed -nE 's/^Server public key is ([0-9]+) bit$/\1/p' <<<"$out" | head -n 1)
  [ -n "$cipher" ] && [ -n "$bits" ] || return 0
  list=$("$OPENSSL" ciphers -v "$cipher:@SECLEVEL=0" 2>/dev/null)
  awk -v c="$cipher" '$1 == c && $3 == "Kx=RSA" { f = 1 } END { exit !f }' <<<"$list" &&
    echo "RSA-$bits"
}

# alert_name NUMBER OUTPUT: the name OpenSSL gives the server's TLS alert, such as
# "unrecognized name" from "...:tlsv1 unrecognized name:...:SSL alert number 112".
alert_name() {
  local name
  name=$(sed -nE "s/.*:SSL routines:[^:]*:([^:]*):.*SSL alert number $1\$/\1/p" <<<"$2" | head -n 1 |
           sed -E 's/^(ssl\/tls|sslv3|tlsv1|tlsv13) //; s/^alert //; s/,//g')
  echo "${name:-number $1}"
}

# pq_result STATUS OUTPUT GROUP: print "yes|no|unknown,reason" for the handshake that offered
# only GROUP, from s_client's exit status and its stdout and stderr together. Yes means GROUP is
# on the "Negotiated TLS1.3 group:" line, or first on a "Server Temp Key:" or "Peer Temp Key:"
# line (as some OpenSSL versions print it). No means the server
# refused the group with an alert that says there is no shared group (handshake failure 40,
# illegal parameter 47, insufficient security 71), or finished the handshake with another key
# exchange (or picked one OpenSSL then refused: "dh key too small"). Anything else could be the
# network or the host, so it is unknown.
pq_result() {
  local status="$1" out="$2" group="$3" alert
  alert=$(sed -nE 's/.*SSL alert number ([0-9]+).*/\1/p' <<<"$out" | head -n 1)
  if grep -qx "Negotiated TLS1.3 group: $group" <<<"$out" ||
       grep -qE "^(Server|Peer) Temp Key: $group(,|\$)" <<<"$out"; then echo "yes,"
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

# The post-quantum groups to offer, one per line, picked by the classifier's own rule.
pq_groups=
if openssl_groups=$("$OPENSSL" list -tls-groups -tls1_3 2>/dev/null); then
  pq_groups=$(python3 -m pqcinv pq-groups <<<"$openssl_groups" 2>/dev/null)
fi
if [ -n "$pq_groups" ]; then
  refused_all="refused every post-quantum group OpenSSL $ver could offer ($(grep -c . <<<"$pq_groups"))"
else
  warn "pq-check: could not read OpenSSL's post-quantum groups ('$OPENSSL list -tls-groups' or 'python3 -m pqcinv pq-groups' failed or listed none). Offering only X25519MLKEM768."
  pq_groups=X25519MLKEM768
  refused_all="refused X25519MLKEM768; could not read OpenSSL's group list"
fi

# offer_groups CONNECT HOST: offer each post-quantum group in turn, as described at the top, sending
# HOST as the site name (none when HOST is empty). Sets
# result ("yes|no|unknown,reason"), pq_group, skip_default (no default handshake) and
# first_silent: the first try (X25519MLKEM768, as browsers send it) got no answer at all (timed
# out, reset, no answer) or a TLS alert that does not mean "no shared group", as from a server, or
# a box in front of it, that breaks on a large post-quantum offer.
offer_groups() {
  local t="$1" host="$2" g out try refused= unclear= first_unclear= first_try=yes
  # refused: some group got a "no shared group" alert. unclear: the first try with no answer
  # from TLS (timed out, refused, reset, ...). first_unclear: the first try of any unclear kind,
  # other alerts included.
  result=; skip_default=; first_silent=; pq_group=
  for g in $pq_groups; do
    out=$(with_time_limit "$LIMIT" "$OPENSSL" s_client -connect "$t" ${host:+-servername "$host"} \
            -groups "$g" </dev/null 2>&1)
    try=$(pq_result "$?" "$out" "$g")
    if [ -n "$first_try" ]; then
      case "$try" in
        "unknown,timed out"|"unknown,connection reset"|"unknown,no answer"|"unknown,server alert: "*)
          first_silent=yes ;;
      esac
    fi
    case "$try" in
      yes,*) result=$try; pq_group=$g; break ;;
      "no,server refused") refused=yes ;;   # try the next group
      # The server finished a handshake without the group: TLS 1.2, where no group would work.
      no,*) result=$try; break ;;
      # The server answers TLS and rejects the offer: refused, if another group was clearly refused.
      "unknown,server alert: "*) first_unclear=${first_unclear:-$try} ;;
      "unknown,timed out"|"unknown,connection refused"|"unknown,name not found")
        unclear=${unclear:-$try}; first_unclear=${first_unclear:-$try}
        # On the first try, nothing to talk to (or, after a time out, a server that drops
        # post-quantum offers): more such handshakes would only cost more time limits. A time out
        # still gets the classical try below.
        [ -n "$first_try" ] && { skip_default=yes; break; }
        # The server answered before. Stop offering groups after a time out, to save time, but
        # still run the default handshake.
        [ "$try" = "unknown,timed out" ] && break ;;
      *) unclear=${unclear:-$try}; first_unclear=${first_unclear:-$try} ;;
    esac
    first_try=
  done
  if [ -z "$result" ]; then
    if [ -n "$refused" ]; then result=${unclear:-"no,$refused_all"}
    else result=${first_unclear:-"no,$refused_all"}
    fi
  fi
}

# key_exchange CONNECT HOST [S_CLIENT OPTIONS]: one handshake with those options, sending HOST as
# the site name (none when HOST is empty). Sets default to
# the group (or RSA-N) agreed on, and default_detail when a Diffie-Hellman key too small for
# OpenSSL 3 had its size read at security level 0.
key_exchange() {
  local t="$1" host="$2" both out err
  shift 2
  default=; default_detail=
  # Keep stdout and stderr apart: stderr lines come back marked, and are split off.
  both=$({ with_time_limit "$LIMIT" "$OPENSSL" s_client -connect "$t" ${host:+-servername "$host"} "$@" \
             </dev/null 2>&1 1>&3 3>&- | sed 's/^/pq-check-stderr: /'; } 3>&1)
  out=$(grep -v '^pq-check-stderr: ' <<<"$both")
  err=$(sed -n 's/^pq-check-stderr: //p' <<<"$both")
  default=$(group_of <<<"$out")
  # TLS 1.2 or older with no group line: RSA key exchange, if the agreed cipher uses it.
  [ -n "$default" ] || default=$(rsa_kx_of <<<"$out")
  # OpenSSL 3 stops at a Diffie-Hellman key under 2048 bits, printing "dh key too small" on
  # stderr and no size. Those are the weakest servers, so try once more at security level 0,
  # with DHE suites only (TLS 1.2, as TLS 1.3 suites ignore -cipher), only to read the size.
  if [ -z "$default" ] && grep -q 'dh key too small' <<<"$err"; then
    default=$(with_time_limit "$LIMIT" "$OPENSSL" s_client -connect "$t" ${host:+-servername "$host"} \
                -no_tls1_3 -cipher 'kDHE:@SECLEVEL=0' </dev/null 2>/dev/null | group_of)
    case "$default" in
      DH-*) default_detail="client refused the key as too small; size read at security level 0" ;;
      *) default= ;;
    esac
  fi
}

echo "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq"
while read -r t addr _ || [ -n "$t" ]; do
  [ -n "$t" ] || continue
  # Send the host part as the site name (SNI) only when it is a name: the protocol forbids an IP
  # address there, and some servers reject one. IPv6 targets are bracketed: [2001:db8::1]:443.
  host="${t%:*}"
  case "$host" in
    \[*|*:*) host= ;;
  esac
  [[ "$host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && host=
  # Connect to the pinned address, if any (IPv6 in brackets), on the target's port.
  c="$t"
  if [ -n "$addr" ]; then
    addr="${addr#[}"; addr="${addr%]}"
    case "$addr" in
      *:*) c="[$addr]:${t##*:}" ;;
      *) c="$addr:${t##*:}" ;;
    esac
  fi
  offer_groups "$c" "$host"
  default=; default_detail=
  [ -n "$skip_default" ] || key_exchange "$c" "$host"
  # No answer to X25519MLKEM768 and no group from the default handshake (which offers a
  # post-quantum group too, with OpenSSL 3.5 and newer): offer only classical groups, once. If the
  # server agrees, it breaks on post-quantum offers, as an old load balancer or firewall can.
  breaks=
  if [ -n "$first_silent" ] && [ -z "$default" ]; then
    key_exchange "$c" "$host" -groups X25519:P-256:P-384
    if [ -n "$default" ] && [ -n "$skip_default" ]; then
      # The only sign of trouble is one time out (the default handshake was skipped), which a
      # lost packet could cause too. The server answers, so offer the post-quantum groups again:
      # breaks only if the first one again gets no answer.
      offer_groups "$c" "$host"
    fi
    if [ -n "$default" ] && [ -n "$first_silent" ]; then
      breaks=yes
      default_detail="agreed only when no post-quantum group was offered${default_detail:+; $default_detail}"
      case "$result" in
        yes,*) ;;   # a smaller post-quantum offer got through
        *) result="no,breaks when offered post-quantum key exchange" ;;
      esac
    fi
  fi
  echo "$t,${result%%,*},${default:-},${result#*,},$default_detail,$pq_group,$breaks"
done < "$TARGETS"
