#!/usr/bin/env bash
# Shared helpers for the collectors. Source this file; don't run it.

# shellcheck disable=SC2034
PQCINV_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Let collectors run "python3 -m pqcinv" without installing the package.
export PYTHONPATH="$PQCINV_ROOT${PYTHONPATH:+:$PYTHONPATH}"

log()  { printf '\033[1m==>\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
error() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; }
die()  { error "$@"; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

need() {  # need TOOL "why"
  have "$1" || die "$1 is not installed. $2"
}

need_time_limit() {  # stop now if with_time_limit has nothing to run with
  have timeout || have gtimeout || have perl ||
    die "No way to limit how long a command runs. Install coreutils (timeout, or gtimeout on macOS: brew install coreutils) or perl."
}

# with_time_limit SECS CMD...: run CMD, stopping it after SECS seconds, like GNU timeout.
# Uses timeout (Linux), gtimeout (Homebrew coreutils), else the perl supervisor below.
# Exits with CMD's status, or 124 if CMD ran out of time. Returns 125 if SECS is not a
# positive whole number or no tool is found: call need_time_limit first so that a missing
# tool stops the script instead of failing every command.
with_time_limit() {
  if ! [[ "${1:-}" =~ ^[0-9]+$ ]] || [ "$1" -eq 0 ]; then
    error "with_time_limit: '${1:-}' is not a positive whole number of seconds."
    return 125
  fi
  if have timeout; then timeout "$@"
  elif have gtimeout; then gtimeout "$@"
  elif have perl; then perl -e "$PQCINV_PERL_TIME_LIMIT" "$@"
  else
    error "with_time_limit: no timeout, gtimeout or perl. Install coreutils (brew install coreutils on macOS) or perl."
    return 125
  fi
}

# The perl fallback. Runs the command in its own process group so that, on time out,
# TERM (then KILL after a second) reaches everything it started, not just the command.
# Polls instead of using alarm, so a command that ignores SIGALRM is still stopped.
PQCINV_PERL_TIME_LIMIT='
  my $secs = shift;
  my $pid = fork;
  defined $pid or die "with_time_limit: cannot fork: $!\n";
  if ($pid == 0) {
    setpgrp(0, 0);
    exec { $ARGV[0] } @ARGV;
    print STDERR "with_time_limit: cannot run $ARGV[0]: $!\n";
    exit 127;
  }
  setpgrp($pid, $pid);    # also here, so the group exists before we may signal it

  # Pass Ctrl-C and kill on to the whole group; we exit once the command does.
  $SIG{INT}  = sub { kill "INT",  -$pid };
  $SIG{TERM} = sub { kill "TERM", -$pid };

  sub wait_for {          # wait_for TENTHS: 1 once the command has exited
    my $tenths = shift;
    for (1 .. $tenths) {
      return 1 if waitpid($pid, 1) == $pid;    # 1 is WNOHANG
      select(undef, undef, undef, 0.1);
    }
    return waitpid($pid, 1) == $pid;
  }

  if (wait_for($secs * 10)) {
    exit($? & 127 ? 128 + ($? & 127) : $? >> 8);
  }
  kill "TERM", -$pid;
  wait_for(10);
  kill "KILL", -$pid;     # anything left in the group, grandchildren included
  waitpid($pid, 0);
  exit 124;
'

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

# ranges_of 4|6: the words of SCAN_RANGES for nmap's IPv4 run, or for its IPv6 run (nmap -6), which
# are those with a colon. nmap skips IPv6 targets unless it runs with -6.
ranges_of() {
  local w
  for w in ${SCAN_RANGES:-}; do
    case "$w" in
      *:*) if [ "$1" = 6 ]; then printf '%s ' "$w"; fi ;;
      *) if [ "$1" = 4 ]; then printf '%s ' "$w"; fi ;;
    esac
  done
}

# openssl_35 WHO: is $OPENSSL (default: openssl on PATH) OpenSSL 3.5 or newer? Sets OPENSSL and
# openssl_version. If not, says so on stderr, as "WHO: ...", and returns 1.
openssl_35() {
  local major rest minor
  OPENSSL="${OPENSSL:-openssl}"
  openssl_version=$("$OPENSSL" version 2>/dev/null | awk '{print $2}')
  major=${openssl_version%%.*}; rest=${openssl_version#*.}; minor=${rest%%.*}
  if [ -z "$openssl_version" ] || ! [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] ||
       [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then
    echo "$1: $OPENSSL is version ${openssl_version:-unknown}. OpenSSL 3.5 or newer is needed. Skipping." >&2
    return 1
  fi
}

# tls_target TARGET [ADDRESS [SITE]]: how to reach one line of tls-targets.txt ("host:port", or a
# host pinned to an address: "www.example.com:443 192.0.2.1", the IPv6 address bracketed or not,
# and for a CDN's origin the site whose name the CDN sends: "10.0.0.5:443 10.0.0.5 shop.example.com").
# Sets tls_connect, the host:port to connect to (the pinned address, if any, an IPv6 address in
# brackets, on the target's port), and tls_sni, the site name (SNI) to send: SITE if given, else the
# host part when it is a name, empty for an IPv4 or IPv6 address, as the protocol forbids an address
# there and some servers reject one.
tls_target() {
  local t="$1" addr="${2:-}"
  tls_sni="${t%:*}"
  case "$tls_sni" in
    \[*|*:*) tls_sni= ;;
  esac
  [[ "$tls_sni" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && tls_sni=
  [ -z "${3:-}" ] || tls_sni="$3"
  tls_connect="$t"
  if [ -n "$addr" ]; then
    addr="${addr#[}"; addr="${addr%]}"
    case "$addr" in
      *:*) tls_connect="[$addr]:${t##*:}" ;;
      *) tls_connect="$addr:${t##*:}" ;;
    esac
  fi
}
