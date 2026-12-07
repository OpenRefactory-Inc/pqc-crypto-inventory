#!/usr/bin/env bash
# Step 4: run host-crypto.sh on every server in HOSTS_FILE over SSH.
#
# Uses your normal SSH keys and needs passwordless sudo on each server.
# If you already use Ansible, this does the same thing:
#   ansible all -b -m script -a collectors/04-hosts/host-crypto.sh
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
require_permission
if [ -z "${HOSTS_FILE:-}" ] || [ ! -f "$HOSTS_FILE" ]; then die "Set HOSTS_FILE in config.env to a file of servers."; fi
OUT="$RESULTS_DIR/04-hosts"
mkdir -p "$OUT"
SCRIPT="$(dirname "$0")/host-crypto.sh"
CREDS="$(dirname "$0")/credentials-crypto.sh"

ok=0; failed=0
while read -r h; do
  case "$h" in ''|\#*) continue ;; esac
  log "Checking $h"
  if ssh -o BatchMode=yes -o ConnectTimeout=10 "$h" 'sudo -n bash -s' < "$SCRIPT" \
       > "$OUT/$(safe_name "$h").jsonl" 2>/dev/null; then
    ok=$((ok + 1))
    # Users' SSH keys, authorized_keys, GPG keys and SSH client settings on the same server
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$h" 'sudo -n bash -s' < "$CREDS" \
      > "$OUT/$(safe_name "$h")-credentials.jsonl" 2>/dev/null || warn "Could not collect credentials on $h"
  else
    warn "Could not run on $h (SSH or sudo failed)"
    failed=$((failed + 1))
  fi
done < "$HOSTS_FILE"
log "Step 4 hosts done: $ok succeeded, $failed failed. Results are in $OUT"
