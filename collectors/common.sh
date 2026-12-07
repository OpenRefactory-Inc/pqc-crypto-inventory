#!/usr/bin/env bash
# Shared helpers for the collectors. Source this file; don't run it.

# shellcheck disable=SC2034
PQCINV_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Let collectors run "python3 -m pqcinv" without installing the package.
export PYTHONPATH="$PQCINV_ROOT${PYTHONPATH:+:$PYTHONPATH}"

log()  { printf '\033[1m==>\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

need() {  # need TOOL "why"
  have "$1" || die "$1 is not installed. $2"
}

load_config() {
  local cfg="${PQCINV_CONFIG:-$PQCINV_ROOT/config.env}"
  [ -f "$cfg" ] || die "No config file at $cfg. Copy config.env.example to config.env and edit it."
  # shellcheck disable=SC1090
  . "$cfg"
  RESULTS_DIR="${RESULTS_DIR:-./results}"
  OUT_DIR="${OUT_DIR:-./inventory}"
  mkdir -p "$RESULTS_DIR"
}

require_permission() {
  if [ "${SCAN_I_HAVE_PERMISSION:-no}" != "yes" ]; then
    die "Set SCAN_I_HAVE_PERMISSION=yes in config.env once you have permission to scan these systems."
  fi
}

safe_name() {  # turn host:port or an image name into a safe file name
  printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'
}

timestamp() { date +%Y%m%d-%H%M%S; }
