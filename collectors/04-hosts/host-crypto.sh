#!/usr/bin/env bash
# host-crypto.sh: list the crypto libraries, settings and keys on one Linux server.
#
# Run it as root on each server. It only reads; it changes nothing.
#   sudo ./host-crypto.sh > "$(hostname)-crypto.jsonl"
#
# Output is JSON lines that `pqc-inventory build` understands. It needs only bash and
# standard tools, so it runs on servers without Python.
#
# PQCINV_BINARIES="/opt/app/bin/server /usr/local/bin/agent" adds programs to check for
# built-in crypto even when they are not running.
set -u

HOST="${PQCINV_HOST:-$(hostname -f 2>/dev/null || hostname)}"

j() {  # print a JSON string
  local s=${1-}
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; s=${s//$'\r'/}; s=${s//$'\n'/\\n}
  printf '"%s"' "$s"
}

emit() {  # emit TYPE key value [key value ...]
  printf '{"pqcinv":"host","host":%s,"type":%s' "$(j "$HOST")" "$(j "$1")"
  shift
  while [ $# -gt 1 ]; do printf ',%s:%s' "$(j "$1")" "$(j "$2")"; shift 2; done
  printf '}\n'
}

LIBS='openssl|libssl|gnutls|libnss3|^nss |wolfssl|mbedtls|libgcrypt|boringssl'

# 1. Crypto libraries installed through the package manager
if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -W -f='${Package} ${Version} ${Status}\n' 2>/dev/null |
    awk '$NF=="installed" {print $1, $2}' | grep -E "$LIBS" |
    while read -r name ver; do emit library name "$name" version "$ver"; done
elif command -v rpm >/dev/null 2>&1; then
  rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null | grep -E "$LIBS" |
    while read -r name ver; do emit library name "$name" version "$ver"; done
elif command -v apk >/dev/null 2>&1; then
  apk info -v 2>/dev/null | grep -E "$LIBS" |
    sed -E 's/^(.*)-([0-9][^-]*-r[0-9]+)$/\1 \2/' |
    while read -r name ver; do emit library name "$name" version "$ver"; done
fi
if command -v openssl >/dev/null 2>&1; then
  emit openssl_cli version "$(openssl version 2>/dev/null)"
fi

# 2. Running programs that have a crypto library loaded right now
# (skipping this script's own session, so sudo, sort and friends don't show up)
session_of() { sed 's/.*) //' "$1/stat" 2>/dev/null | awk '{print $4}'; }
OUR_SID=$(session_of /proc/$$)
for p in /proc/[0-9]*; do
  [ -r "$p/maps" ] || continue
  [ "$(session_of "$p")" = "$OUR_SID" ] && continue
  libs=$(grep -oE '(libssl|libcrypto|libgnutls|libnss3|libgcrypt|libmbedtls|libwolfssl)[^ /]*\.so[^ ]*' "$p/maps" 2>/dev/null | sort -u)
  [ -n "$libs" ] || continue
  comm=$(cat "$p/comm" 2>/dev/null)
  for lib in $libs; do echo "$comm $lib"; done
done | sort -u | while read -r comm lib; do emit process_lib process "$comm" lib "$lib"; done

# 3. Java runtimes that are running
for pid in $(pgrep -x java 2>/dev/null); do
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || continue
  echo "$exe"
done | sort -u | while read -r exe; do
  ver=$("$exe" -version 2>&1 | head -n 1)
  emit java path "$exe" version "$ver"
done

# 4. SSH server settings and host keys
if command -v sshd >/dev/null 2>&1; then
  cfg=$(sshd -T 2>/dev/null)
  if [ -n "$cfg" ]; then
    emit sshd kexalgorithms "$(echo "$cfg" | awk '$1=="kexalgorithms"{print $2}')" \
                hostkeyalgorithms "$(echo "$cfg" | awk '$1=="hostkeyalgorithms"{print $2}')"
  fi
fi
for f in /etc/ssh/ssh_host_*_key.pub; do
  [ -r "$f" ] || continue
  read -r bits _ _ alg < <(ssh-keygen -l -f "$f" 2>/dev/null) || continue
  emit ssh_hostkey file "$f" bits "$bits" alg "${alg//[()]/}"
done

# 5. TLS settings in common web servers and proxies
for d in /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy /etc/lighttpd /etc/postfix /etc/dovecot; do
  [ -d "$d" ] || continue
  grep -rnE '^\s*(ssl_protocols|ssl_ecdh_curve|ssl_conf_command\s+Groups|SSLProtocol|SSLOpenSSLConfCmd\s+(Curves|Groups)|ssl-default-bind-curves|ssl-default-bind-options|smtpd_tls_eecdh_grade|ssl_min_protocol|ssl_curve_list)' "$d" 2>/dev/null |
    while IFS=: read -r file _ line; do emit tls_config file "$file" line "${line#"${line%%[![:space:]]*}"}"; done
done

# 6. System-wide crypto policy (RHEL, Fedora, CentOS)
if command -v update-crypto-policies >/dev/null 2>&1; then
  emit crypto_policy value "$(update-crypto-policies --show 2>/dev/null)"
fi

# 7. Crypto built into programs. Go and Rust programs, and anything statically linked, carry
#    their own crypto instead of loading the system's OpenSSL, so section 2 can't see them.
#    This reads the version strings compilers leave inside each running program.
scan_binary() {  # scan_binary PATH PROCESS
  local f="$1" comm="$2" size go crates ossl c
  [ -f "$f" ] && [ -r "$f" ] || return 0
  size=$(stat -c %s "$f" 2>/dev/null || echo 0)
  [ "$size" -lt 524288000 ] || return 0                       # skip anything over 500 MB
  if grep -a -q "Go buildinf:" "$f" 2>/dev/null; then
    go=$(grep -a -o -E 'Go buildinf:.{0,64}go1\.[0-9]+(\.[0-9]+)?' "$f" 2>/dev/null | grep -a -o -E 'go1\.[0-9]+(\.[0-9]+)?' | head -n 1)
    [ -n "$go" ] || go=$(grep -a -o -m 1 -E 'go1\.[0-9]+(\.[0-9]+)?' "$f" 2>/dev/null | head -n 1)
    emit go_runtime path "$f" process "$comm" version "${go#go}"
  fi
  # Rust programs keep crate paths like /rustls-0.23.27/ in their panic messages
  crates=$(grep -a -o -E '/(rustls|ring|aws-lc-rs|aws-lc-sys|openssl-sys|boring|boring-sys|native-tls)-[0-9]+\.[0-9]+\.[0-9]+/' "$f" 2>/dev/null | tr -d / | sort -u)
  for c in $crates; do
    emit rust_crate path "$f" process "$comm" crate "${c%-*}" version "${c##*-}"
  done
  # An OpenSSL compiled into the program (dynamically linked ones are covered by section 1 and 2)
  ossl=$(grep -a -o -m 1 -E 'OpenSSL [0-9]+\.[0-9]+\.[0-9]+[a-z]?' "$f" 2>/dev/null | head -n 1)
  if [ -n "$ossl" ] && ! grep -q -E 'libssl|libcrypto' "/proc/$3/maps" 2>/dev/null; then
    emit embedded_openssl path "$f" process "$comm" version "${ossl#OpenSSL }"
  fi
}

declare -A SEEN=()
for p in /proc/[0-9]*; do
  [ "$(session_of "$p")" = "$OUR_SID" ] && continue
  exe=$(readlink "$p/exe" 2>/dev/null) || continue
  exe="${exe% (deleted)}"
  [ -n "${SEEN[$exe]:-}" ] && continue
  SEEN[$exe]=1
  scan_binary "$exe" "$(cat "$p/comm" 2>/dev/null)" "${p#/proc/}"
done
for f in ${PQCINV_BINARIES:-}; do
  [ -n "${SEEN[$f]:-}" ] || scan_binary "$f" "$(basename "$f")" "none"
done

# 8. VPN settings. WireGuard never answers scans, and IPsec proposals are clearest in the config.
#    Only counts and algorithm names are written: no keys, pre-shared keys or peer addresses.
if command -v wg >/dev/null 2>&1 && [ -n "$(wg show interfaces 2>/dev/null)" ]; then
  wg show all dump 2>/dev/null | awk -F'\t' '
    NF==5 {ifs[$1]=1}
    NF>=8 {peers[$1]++; if ($3 != "(none)") psk[$1]++}
    END {for (i in ifs) printf "%s %d %d\n", i, peers[i], psk[i]}' \
  | while read -r ifc np nk; do emit wireguard interface "$ifc" peers "$np" psk_peers "$nk" source live; done
else
  for f in /etc/wireguard/*.conf; do
    [ -f "$f" ] || continue
    emit wireguard interface "$(basename "$f" .conf)" peers "$(grep -c -i '^\[Peer\]' "$f")" \
      psk_peers "$(grep -c -i '^[[:space:]]*PresharedKey' "$f")" source config
  done
fi
for f in /etc/swanctl/swanctl.conf /etc/swanctl/conf.d/*.conf /etc/ipsec.conf /etc/ipsec.d/*.conf \
         /etc/strongswan/swanctl/conf.d/*.conf; do
  [ -f "$f" ] || continue
  grep -E '^[[:space:]]*(proposals|esp_proposals|ike|esp|phase2alg)[[:space:]]*=' "$f" 2>/dev/null \
    | while read -r line; do emit ipsec_config file "$f" line "$line"; done
done
