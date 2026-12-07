#!/usr/bin/env bash
# Step 4: list the crypto libraries inside each container image with Syft.
set -euo pipefail
# shellcheck source=collectors/common.sh
. "$(dirname "$0")/../common.sh"
load_config
if [ -z "${IMAGES_FILE:-}" ] || [ ! -f "$IMAGES_FILE" ]; then die "Set IMAGES_FILE in config.env to a file of images."; fi
need syft "Install it from https://github.com/anchore/syft"
OUT="$RESULTS_DIR/04-hosts/containers"
mkdir -p "$OUT"

while read -r img; do
  case "$img" in ''|\#*) continue ;; esac
  log "Syft $img"
  syft scan "$img" -o json -q > "$OUT/$(safe_name "$img").syft.json" || warn "Syft could not scan $img"
done < "$IMAGES_FILE"
log "Step 4 containers done. Results are in $OUT"
