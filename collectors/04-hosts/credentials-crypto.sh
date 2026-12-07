#!/usr/bin/env bash
# credentials-crypto.sh: the keys people and automation use, on one machine.
#
# Finds:
#   - SSH keys loaded in the agent, public key files in ~/.ssh, and authorized_keys entries
#   - GPG (OpenPGP) keys in the keyring
#   - Git commit-signing settings
#   - which key exchange the SSH client asks for (does it request post-quantum?)
#
# Run it as yourself on a laptop, or as root on a server to cover every user's ~/.ssh:
#   ./credentials-crypto.sh > "$(hostname)-$(whoami)-credentials.jsonl"
# As root, PQCINV_ONLY_ME=1 limits it to root's own keys.
#
# It only reads PUBLIC information: key types, sizes and fingerprints. It never reads or
# prints private keys, and it leaves out key comments, which often hold email addresses.
set -u

HOST="${PQCINV_HOST:-$(hostname -f 2>/dev/null || hostname)}"

j() {  # print a JSON string
  local s=${1-}
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; s=${s//$'\r'/}; s=${s//$'\n'/\\n}
  printf '"%s"' "$s"
}

emit() {  # emit TYPE key value [key value ...]
  printf '{"pqcinv":"cred","host":%s,"type":%s' "$(j "$HOST")" "$(j "$1")"
  shift
  while [ $# -gt 1 ]; do printf ',%s:%s' "$(j "$1")" "$(j "$2")"; shift 2; done
  printf '}\n'
}

# ssh-keygen -l prints: "<bits> <fingerprint> <comment...> (<TYPE>)". Keep bits, fingerprint, type.
ssh_lines() {  # ssh_lines USER SOURCE  (reads ssh-keygen -l / ssh-add -l output on stdin)
  local user="$1" source="$2" bits fp rest type
  while read -r bits fp rest; do
    case "$bits" in ''|*[!0-9]*) continue ;; esac
    type="${rest##*(}"; type="${type%)}"
    emit ssh_key user "$user" source "$source" bits "$bits" alg "$type" fingerprint "$fp"
  done
}

scan_home() {  # scan_home USER HOMEDIR
  local user="$1" home="$2" f
  [ -d "$home/.ssh" ] || return 0
  for f in "$home"/.ssh/*.pub; do
    [ -r "$f" ] || continue
    ssh-keygen -l -f "$f" 2>/dev/null | ssh_lines "$user" "file:$(basename "$f")"
  done
  for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [ -r "$f" ] || continue
    # ssh-keygen -l reads every key line of an authorized_keys file
    ssh-keygen -l -f "$f" 2>/dev/null | ssh_lines "$user" "authorized_keys"
  done
}

ME="$(id -un)"

# 1. SSH keys: the agent (current user only), then key files
if command -v ssh-add >/dev/null 2>&1 && [ -n "${SSH_AUTH_SOCK:-}" ]; then
  ssh-add -l 2>/dev/null | ssh_lines "$ME" "agent"
fi
if [ "$(id -u)" -eq 0 ] && [ "${PQCINV_ONLY_ME:-0}" != "1" ]; then
  # As root: every account with a home directory (set PQCINV_ONLY_ME=1 to skip this)
  while IFS=: read -r user _ uid _ _ home _; do
    { [ "$uid" -ge 1000 ] || [ "$uid" -eq 0 ]; } || continue
    scan_home "$user" "$home"
  done < /etc/passwd
else
  scan_home "$ME" "$HOME"
fi

# 2. GPG keys (algorithm numbers per RFC 4880 / RFC 9580)
if command -v gpg >/dev/null 2>&1; then
  gpg --batch --list-keys --with-colons 2>/dev/null |
    awk -F: '$1=="pub"||$1=="sub" {print $1, $3, $4, $5, $12, $17}' |
    while read -r kind bits algo keyid caps curve; do
      emit gpg_key user "$ME" kind "$kind" bits "$bits" algo "$algo" keyid "$keyid" \
           capabilities "$caps" curve "${curve:-}"
    done
fi

# 3. Git commit signing
if command -v git >/dev/null 2>&1; then
  fmt="$(git config --global --get gpg.format 2>/dev/null)"
  key="$(git config --global --get user.signingkey 2>/dev/null)"
  sign="$(git config --global --get commit.gpgsign 2>/dev/null)"
  if [ -n "$fmt$key$sign" ]; then
    keytype=""
    if [ "${fmt:-openpgp}" = "ssh" ] && [ -r "${key/#\~/$HOME}" ]; then
      keytype="$(ssh-keygen -l -f "${key/#\~/$HOME}" 2>/dev/null | sed -nE 's/^([0-9]+) .*\(([^)]+)\)$/\1 \2/p')"
    fi
    emit git_signing user "$ME" format "${fmt:-openpgp}" sign_commits "${sign:-false}" key_type "$keytype"
  fi
fi

# 4. Which key exchange does the SSH client ask for?
if command -v ssh >/dev/null 2>&1; then
  kex="$(ssh -G pqcinv-check.invalid 2>/dev/null | awk '$1=="kexalgorithms"{print $2}')"
  [ -n "$kex" ] && emit ssh_client user "$ME" kexalgorithms "$kex" version "$(ssh -V 2>&1)"
fi
