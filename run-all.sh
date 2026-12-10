#!/usr/bin/env bash
# run-all.sh: run the collectors for a playbook, then build the inventory.
#
#   ./run-all.sh --playbook quick          # steps 2, 3 and 8
#   ./run-all.sh --playbook full           # steps 2 to 8
#   ./run-all.sh --playbook full-extras    # everything, plus eBPF tracing and monitoring tips
#   ./run-all.sh --build-only              # just rebuild the inventory from existing results
#
# Options:
#   --config FILE   use FILE instead of ./config.env
#   --yes           don't ask for confirmation before scanning (for scheduled runs)
#
# Steps that can't run unattended (Zeek, vendor answers, eBPF tracing) are picked up
# from the results folder if they are there, and explained if they are not.
set -euo pipefail
cd "$(dirname "$0")"
PLAYBOOK=quick
ASSUME_YES=no
BUILD_ONLY=no
while [ $# -gt 0 ]; do
  case "$1" in
    --playbook) PLAYBOOK="${2:?}"; shift 2 ;;
    --config) export PQCINV_CONFIG="${2:?}"; shift 2 ;;
    --yes) ASSUME_YES=yes; shift ;;
    --build-only) BUILD_ONLY=yes; shift ;;
    -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
done
case "$PLAYBOOK" in quick|full|full-extras) ;; *) echo "Playbook must be quick, full or full-extras." >&2; exit 2 ;; esac

. collectors/common.sh
load_config
need python3 "Python 3.9 or newer is needed to build the inventory."

C=collectors
step() { printf '\n\033[1m--- %s ---\033[0m\n' "$*" >&2; }
skip() { printf '    skipped: %s\n' "$*" >&2; }

if [ "$BUILD_ONLY" = no ]; then
  require_permission
  echo "Playbook: $PLAYBOOK"
  echo "Ranges:   ${SCAN_RANGES:-none}"
  echo "Results:  $RESULTS_DIR"
  if [ "$ASSUME_YES" != yes ]; then
    read -r -p "You confirm you are allowed to scan these systems. Continue? [y/N] " ans
    case "$ans" in y|Y|yes|YES) ;; *) echo "Stopped."; exit 1 ;; esac
  fi

  step "Step 1: list what you run"
  echo "    Manual. Keep your list of ranges, domains, servers, images and vendors in config.env." >&2

  step "Step 2: scan your network"
  "$C/02-network/scan-network.sh" || warn "Step 2 had errors. Continuing."
  "$C/02-network/udp-check.sh" || warn "UDP checks had errors. Continuing."

  step "Step 3: certificates and login keys"
  "$C/03-identity/collect-identity.sh" || warn "Step 3 had errors. Continuing."
  if [ -n "${GITHUB_ORG:-}" ]; then "$C/03-identity/github-keys.sh" || warn "GitHub keys had errors. Continuing."
  else skip "GITHUB_ORG is not set, so GitHub keys are not listed"; fi

  if [ "$PLAYBOOK" != quick ]; then
    step "Step 4: servers, containers and credentials"
    mkdir -p "$RESULTS_DIR/04-hosts"
    "$C/04-hosts/credentials-crypto.sh" > "$RESULTS_DIR/04-hosts/$(safe_name "$(hostname)-$(id -un)")-credentials.jsonl" \
      || warn "Could not collect this machine's credentials."
    log "Collected this machine's SSH, GPG and Git signing keys. Run collectors/04-hosts/credentials-crypto.sh on each laptop too."
    if [ -n "${HOSTS_FILE:-}" ]; then "$C/04-hosts/run-on-hosts.sh" || warn "Step 4 hosts had errors."
    else skip "HOSTS_FILE is not set"; fi
    if [ -n "${IMAGES_FILE:-}" ]; then "$C/04-hosts/scan-containers.sh" || warn "Step 4 containers had errors."
    else skip "IMAGES_FILE is not set"; fi

    step "Step 5: listen to your network"
    if [ -n "${ZEEK_LOG_DIR:-}" ] && [ -d "$ZEEK_LOG_DIR" ]; then
      mkdir -p "$RESULTS_DIR/05-zeek"
      for f in ssl ssh x509; do
        for src in "$ZEEK_LOG_DIR/$f".log "$ZEEK_LOG_DIR/$f".*.log; do
          [ -f "$src" ] && cp "$src" "$RESULTS_DIR/05-zeek/"
        done
      done
      log "Copied Zeek logs from $ZEEK_LOG_DIR"
    else
      skip "ZEEK_LOG_DIR is not set. See collectors/05-network-listen/README.md to start Zeek."
    fi

    step "Step 6: cloud settings"
    if [ -n "${AWS_PROFILES:-}" ]; then "$C/06-cloud/aws-collect.sh" || warn "Step 6 had errors."
    else skip "AWS_PROFILES is not set"; fi
    if [ -n "${CLOUDFLARE_API_TOKEN:-}" ]; then "$C/06-cloud/cloudflare-collect.sh" || warn "Step 6 had errors on Cloudflare."
    else skip "CLOUDFLARE_API_TOKEN is not set"; fi

    step "Step 7: ask your vendors"
    mkdir -p "$RESULTS_DIR/07-vendors"
    if [ ! -f "$RESULTS_DIR/07-vendors/vendor-answers.csv" ]; then
      cp "$C/07-vendors/vendor-answers.csv" "$RESULTS_DIR/07-vendors/"
      echo "    Created $RESULTS_DIR/07-vendors/vendor-answers.csv. Fill it in from vendor replies." >&2
      echo "    The questions to send are in $C/07-vendors/vendor-questions.md." >&2
    else
      log "Using vendor answers in $RESULTS_DIR/07-vendors/vendor-answers.csv"
    fi
  fi

  if [ "$PLAYBOOK" = full-extras ]; then
    step "Extra: trace TLS calls with eBPF"
    echo "    Run on each Linux server you want to trace, then copy the output into $RESULTS_DIR/04-hosts/:" >&2
    echo "      sudo $C/04-hosts/ebpf-tls-trace.sh 300 > \"\$(hostname)-tls-trace.jsonl\"" >&2
  fi
fi

step "Step 8: put it all together"
BUILD_ARGS=(build "$RESULTS_DIR" --out "$OUT_DIR" --cbom-spec "${CBOM_SPEC:-1.6}")
[ "${NATIONAL_SECURITY_SYSTEMS:-no}" = "yes" ] && BUILD_ARGS+=(--nss)
PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}" python3 -m pqcinv "${BUILD_ARGS[@]}"
echo >&2
echo "Open $OUT_DIR/report.md first. Then add owners and dates in $OUT_DIR/inventory.csv." >&2

if [ "$PLAYBOOK" = full-extras ]; then
  echo >&2
  echo "Extra: keep watching. To rerun the scans every Monday at 2am, add this to cron:" >&2
  echo "  0 2 * * 1 cd $PWD && ./run-all.sh --playbook full --yes >> $RESULTS_DIR/cron.log 2>&1" >&2
fi
