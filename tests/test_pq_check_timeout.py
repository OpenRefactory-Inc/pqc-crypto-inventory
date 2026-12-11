"""pq-check.sh must cap each handshake's run time on Linux and on macOS (issue #3).

Each test runs pq-check.sh with a PATH that holds only the tools it needs, a fake
openssl, and whichever time limit tool the case is about.
"""
import os
import shutil
import signal
import subprocess
import tempfile
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PQ_CHECK = os.path.join(ROOT, "collectors", "02-network", "pq-check.sh")
SCAN_NETWORK = os.path.join(ROOT, "collectors", "02-network", "scan-network.sh")
COMMON = os.path.join(ROOT, "collectors", "common.sh")
BASH = shutil.which("bash") or "/bin/bash"

TOOLS = ["bash", "grep", "sed", "cut", "head", "awk", "cat", "dirname", "sleep"]
PYTHON = sys.executable

# Speaks just enough of "openssl version", "openssl list -tls-groups" and "openssl s_client", with
# OpenSSL 3.6's messages. The group list is FAKE_TLS_GROUPS, or OpenSSL 3.6's when that is unset;
# FAKE_TLS_GROUPS=fail makes the listing fail. s_client -groups G offers the one group G.
# pq.* accepts only X25519MLKEM768, and only-G.* only the group G (such as only-MLKEM1024.*).
# Hosts named classic.* refuse every post-quantum group with a TLS alert (handshake failure), as
# do insecure.* (insufficient security) and illegal.* (illegal parameter); sni.* and denied.* send
# alerts that do not mean "no shared group" (unrecognized name, access denied). odd.* sends
# access denied for X25519MLKEM768 and refuses the rest; oddpq.* sends access denied for
# X25519MLKEM768 and accepts the rest; decode.* refuses X25519MLKEM768 and sends decode error
# for the rest. late.* refuses X25519MLKEM768 and never answers the next offer; gone.* refuses
# X25519MLKEM768 and has nothing listening for the rest. tempkey.* accepts every group but names
# it only on a "Server Temp Key: G, N bits" line, peerkey.* only on a "Peer Temp Key: G" line. For any offer, slow.* never answers, reset.* resets the connection,
# closed.* has nothing listening and nowhere.* has no address.
# Servers that break on post-quantum offers answer only the classical offer
# (-groups X25519:P-256:P-384), with X25519: for every other offer, and for the normal
# handshake, pqdrop.* never answers, pqreset.* resets the connection and pqmute.* closes it with
# no answer. pqreset512.* resets too, but accepts MLKEM512, whose offer is small.
# pqflaky.* never answers its first post-quantum offer (a lost packet, say), then answers as pq.*
# does, and the classical offer with X25519; pqflakyno.* the same, but then refuses every
# post-quantum group, as classic.* does. pqdecode.* sends a decode error alert to every offer but
# the classical one, the normal handshake included, as a box in front of the server may for a
# large first message. pqweakdh.* resets every offer but the classical one, which agrees on
# 1024-bit DHE, as weakdh.* does.
# TLS 1.2 servers: dhe.* uses 2048-bit DHE (OpenSSL 3.x prints "Peer Temp Key"), olddhe.* the
# same as older OpenSSL prints it ("Server Temp Key"), ecdhe.* uses ECDHE on P-256, oldecdhe.*
# ECDHE on P-384 as older OpenSSL prints it, anonecdhe.* ECDHE on a curve OpenSSL has no name
# for ("ECDH, ?, 256 bits"), and weakdh.* uses 1024-bit DHE, which OpenSSL refuses ("dh key too
# small") unless the cipher string has @SECLEVEL=0. rsakx.* uses RSA key exchange
# (AES128-GCM-SHA256) with a 2048-bit key, rsakx1024.* the same with a 1024-bit key, and
# nogroup.* agrees on DHE-RSA-AES128-GCM-SHA256 but prints no temp key line. rsakx10.* and
# rsakx11.* use RSA key exchange (AES256-SHA) over TLSv1 and TLSv1.1. legacy.* agrees on
# AES128-SHA, which "openssl ciphers -v" lists only with @SECLEVEL=0, as when local settings
# exclude it, and exitrsa.* on CAMELLIA128-SHA, whose line it prints but then exits 1.
# "openssl ciphers -v NAME" prints OpenSSL 3.6's TLS 1.3 suites and then NAME's line.
# With FAKE_OPENSSL_CALLS set, each s_client call adds "host [-groups G] [-no_tls1_3 CIPHER]" to
# that file. With FAKE_OPENSSL_4 set, it is OpenSSL 4.1.1, which says a handshake agreed on no
# group with "Negotiated TLS1.3 group NID: 0" where OpenSSL 3 says "Negotiated TLS1.3 group: <NULL>",
# and names alerts "tls alert ..." where OpenSSL 3 says "ssl/tls alert ...". badcert.* sends such an
# alert that does not mean "no shared group" (bad certificate).
FAKE_OPENSSL = """#!%s
NULL_GROUP="Negotiated TLS1.3 group: <NULL>"; SSL_TLS=ssl/tls
[ -z "${FAKE_OPENSSL_4:-}" ] || { NULL_GROUP="Negotiated TLS1.3 group NID: 0"; SSL_TLS=tls; }
if [ "$1" = version ]; then
  if [ -n "${FAKE_OPENSSL_4:-}" ]; then echo "OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)"
  else echo "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)"; fi
  exit 0
fi
if [ "$1" = list ]; then
  [ "$2" = -tls-groups ] || exit 1
  if [ "${FAKE_TLS_GROUPS:-}" = fail ]; then echo "list: Unknown option: -tls-groups" >&2; exit 1; fi
  echo "${FAKE_TLS_GROUPS:-secp256r1:secp384r1:secp521r1:x25519:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024}"
  exit 0
fi
if [ "$1" = ciphers ]; then
  [ "$2" = -v ] || exit 1
  name="${3%%:@SECLEVEL=0}"
  case "$name" in
    AES128-SHA) [ "$name" != "$3" ] || { echo "Error in cipher list" >&2; exit 1; } ;;
  esac
  echo "TLS_AES_256_GCM_SHA384         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(256)            Mac=AEAD"
  echo "TLS_CHACHA20_POLY1305_SHA256   TLSv1.3 Kx=any      Au=any   Enc=CHACHA20/POLY1305(256) Mac=AEAD"
  echo "TLS_AES_128_GCM_SHA256         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(128)            Mac=AEAD"
  case "$name" in
    AES128-SHA) echo "AES128-SHA                     SSLv3   Kx=RSA      Au=RSA   Enc=AES(128)               Mac=SHA1" ;;
    AES256-SHA) echo "AES256-SHA                     SSLv3   Kx=RSA      Au=RSA   Enc=AES(256)               Mac=SHA1" ;;
    CAMELLIA128-SHA) echo "CAMELLIA128-SHA                SSLv3   Kx=RSA      Au=RSA   Enc=Camellia(128)          Mac=SHA1"; exit 1 ;;
    AES128-GCM-SHA256) echo "AES128-GCM-SHA256              TLSv1.2 Kx=RSA      Au=RSA   Enc=AESGCM(128)            Mac=AEAD" ;;
    DHE-RSA-AES128-GCM-SHA256) echo "DHE-RSA-AES128-GCM-SHA256      TLSv1.2 Kx=DH       Au=RSA   Enc=AESGCM(128)            Mac=AEAD" ;;
    ECDHE-RSA-AES128-GCM-SHA256) echo "ECDHE-RSA-AES128-GCM-SHA256    TLSv1.2 Kx=ECDH     Au=RSA   Enc=AESGCM(128)            Mac=AEAD" ;;
    *) echo "Error in cipher list" >&2; exit 1 ;;
  esac
  exit 0
fi
offer=; host=; cipher=; no13=
while [ $# -gt 0 ]; do
  case "$1" in
    -groups) offer="$2"; shift ;;
    -connect) host="$2"; shift ;;
    -cipher) cipher="$2"; shift ;;
    -no_tls1_3) no13=" -no_tls1_3" ;;
  esac
  shift
done
[ -n "${FAKE_OPENSSL_CALLS:-}" ] && echo "$host${offer:+ -groups $offer}$no13${cipher:+ $cipher}" >> "$FAKE_OPENSSL_CALLS"
case "$host" in
  dhe.*|olddhe.*|ecdhe.*|oldecdhe.*|anonecdhe.*)
    case "$host" in
      dhe.*) echo "Peer Temp Key: DH, 2048 bits"; c=DHE-RSA-AES128-GCM-SHA256 ;;
      olddhe.*) echo "Server Temp Key: DH, 2048 bits"; c=DHE-RSA-AES128-GCM-SHA256 ;;
      ecdhe.*) echo "Peer Temp Key: ECDH, prime256v1, 256 bits"; c=ECDHE-RSA-AES128-GCM-SHA256 ;;
      oldecdhe.*) echo "Server Temp Key: ECDH, secp384r1, 384 bits"; c=ECDHE-RSA-AES128-GCM-SHA256 ;;
      anonecdhe.*) echo "Peer Temp Key: ECDH, ?, 256 bits"; c=ECDHE-RSA-AES128-GCM-SHA256 ;;
    esac
    echo "New, TLSv1.2, Cipher is $c"; echo "Server public key is 2048 bit"; exit 0 ;;
  rsakx.*|rsakx1024.*|nogroup.*|rsakx10.*|rsakx11.*|legacy.*|exitrsa.*)
    v=TLSv1.2
    case "$host" in
      rsakx.*) c=AES128-GCM-SHA256; b=2048 ;;
      rsakx1024.*) c=AES128-GCM-SHA256; b=1024 ;;
      nogroup.*) c=DHE-RSA-AES128-GCM-SHA256; b=2048 ;;
      rsakx10.*) c=AES256-SHA; b=2048; v=TLSv1 ;;
      rsakx11.*) c=AES256-SHA; b=2048; v=TLSv1.1 ;;
      legacy.*) c=AES128-SHA; b=2048 ;;
      exitrsa.*) c=CAMELLIA128-SHA; b=2048 ;;
    esac
    echo "CONNECTED(00000003)"; echo "New, $v, Cipher is $c"; echo "Server public key is $b bit"
    exit 0 ;;
  weakdh.*)
    case "$cipher" in
      *@SECLEVEL=0*)
        echo "Peer Temp Key: DH, 1024 bits"; echo "New, TLSv1.2, Cipher is DHE-RSA-AES128-GCM-SHA256"; exit 0 ;;
    esac
    echo "40E7:error:0A00018A:SSL routines:tls_process_ske_dhe:dh key too small:ssl/statem/statem_clnt.c:2355:" >&2
    echo "New, (NONE), Cipher is (NONE)"; exit 1 ;;
esac
case "$host" in
  pqflaky.*|pqflakyno.*)
    if [ "$offer" = X25519:P-256:P-384 ]; then
      echo "CONNECTED(00000003)"; echo "Negotiated TLS1.3 group: X25519"; exit 0
    fi
    seen="$HOME/${host%%%%:*}.seen"
    [ -e "$seen" ] || { : > "$seen"; sleep 5; exit 1; } ;;
esac
case "$host" in
  pqweakdh.*)
    case "$offer:$cipher" in
      *:*@SECLEVEL=0*)
        echo "Peer Temp Key: DH, 1024 bits"; echo "New, TLSv1.2, Cipher is DHE-RSA-AES128-GCM-SHA256"; exit 0 ;;
      X25519:P-256:P-384:*)
        echo "40E7:error:0A00018A:SSL routines:tls_process_ske_dhe:dh key too small:ssl/statem/statem_clnt.c:2355:" >&2
        echo "New, (NONE), Cipher is (NONE)"; exit 1 ;;
    esac
    echo "CONNECTED(00000003)"; echo "write:errno=104" >&2; exit 1 ;;
  pqdecode.*)
    if [ "$offer" = X25519:P-256:P-384 ]; then
      echo "CONNECTED(00000003)"; echo "Negotiated TLS1.3 group: X25519"; exit 0
    fi
    echo "CONNECTED(00000003)"; echo "$NULL_GROUP"
    echo "40E7:error:0A000432:SSL routines:ssl3_read_bytes:tlsv1 alert decode error:ssl/record/rec_layer_s3.c:918:SSL alert number 50" >&2
    exit 1 ;;
  pqdrop.*|pqreset.*|pqmute.*|pqreset512.*)
    case "$host:$offer" in
      *:X25519:P-256:P-384|pqreset512.*:MLKEM512)
        echo "CONNECTED(00000003)"; echo "Negotiated TLS1.3 group: ${offer%%%%:*}"; exit 0 ;;
      pqdrop.*) sleep 5; exit 1 ;;
      pqmute.*) exit 1 ;;
      *) echo "CONNECTED(00000003)"; echo "write:errno=104" >&2; exit 1 ;;
    esac ;;
esac
refuse() {
  echo "CONNECTED(00000003)"; echo "$NULL_GROUP"
  echo "40E7:error:0A000410:SSL routines:ssl3_read_bytes:$SSL_TLS alert handshake failure:ssl/record/rec_layer_s3.c:918:SSL alert number 40" >&2
  exit 1
}
alert() {
  case "$1" in
    insecure) n=71; why="tlsv1 alert insufficient security"; code=42F ;;
    illegal) n=47; why="$SSL_TLS alert illegal parameter"; code=417 ;;
    badcert) n=42; why="$SSL_TLS alert bad certificate"; code=412 ;;
    sni) n=112; why="tlsv1 unrecognized name"; code=458 ;;
    denied) n=49; why="tlsv1 alert access denied"; code=419 ;;
    decode) n=50; why="tlsv1 alert decode error"; code=432 ;;
  esac
  echo "CONNECTED(00000003)"; echo "$NULL_GROUP"
  echo "40E7:error:0A000$code:SSL routines:ssl3_read_bytes:$why:ssl/record/rec_layer_s3.c:918:SSL alert number $n" >&2
  exit 1
}
if [ -n "$offer" ]; then
  case "$host" in
    classic.*) refuse ;;
    insecure.*|illegal.*|sni.*|denied.*|badcert.*) alert "${host%%%%.*}" ;;
    odd.*) [ "$offer" = X25519MLKEM768 ] && alert denied; refuse ;;
    oddpq.*) [ "$offer" = X25519MLKEM768 ] && alert denied ;;
    decode.*) [ "$offer" = X25519MLKEM768 ] && refuse; alert decode ;;
    late.*) [ "$offer" = X25519MLKEM768 ] && refuse; sleep 5; exit 1 ;;
    gone.*)
      [ "$offer" = X25519MLKEM768 ] && refuse
      echo "40E7:error:8000006F:system library:BIO_connect:Connection refused:crypto/bio/bio_sock2.c:183:calling connect()" >&2
      echo "connect:errno=111" >&2; exit 1 ;;
    tempkey.*) echo "CONNECTED(00000003)"; echo "Server Temp Key: $offer, 1216 bits"; exit 0 ;;
    peerkey.*) echo "CONNECTED(00000003)"; echo "Peer Temp Key: $offer"; exit 0 ;;
    slow.*) sleep 5; exit 1 ;;
    reset.*) echo "CONNECTED(00000003)"; echo "write:errno=104" >&2; exit 1 ;;
    closed.*)
      echo "40E7:error:8000006F:system library:BIO_connect:Connection refused:crypto/bio/bio_sock2.c:183:calling connect()" >&2
      echo "connect:errno=111" >&2; exit 1 ;;
    nowhere.*)
      echo "40E7:error:10000080:BIO routines:BIO_lookup_ex:system lib:crypto/bio/bio_addr.c:741:nodename nor servname provided, or not known" >&2
      echo "connect:errno=0" >&2; exit 1 ;;
    pq.*|pqflaky.*) [ "$offer" = X25519MLKEM768 ] || refuse ;;
    pqflakyno.*) refuse ;;
    only-*) case "$host" in "only-$offer."*) ;; *) refuse ;; esac ;;
  esac
  echo "CONNECTED(00000003)"; echo "Negotiated TLS1.3 group: $offer"
else
  echo "Negotiated TLS1.3 group: X25519"
fi
""" % BASH

# Stands in for GNU timeout / gtimeout: notes that it was used, then runs the command.
FAKE_TIMEOUT = """#!%s
echo "$0 $1" >> "%s"
shift
exec "$@"
"""

HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq,site_name\n"
REFUSED_ALL = "refused every post-quantum group OpenSSL 3.5.0 could offer (6)"
# The post-quantum groups pq-check.sh offers with OpenSSL 3.6's list, in order.
PQ_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024", "MLKEM768", "MLKEM512"]

LINUX_CSV = (
    HEADER +
    "pq.example.test:443,yes,X25519,,,X25519MLKEM768,,\n"
    "classic.example.test:8443,no,X25519," + REFUSED_ALL + ",,,,\n"
)


class PqCheckBase(unittest.TestCase):
    """pq-check.sh with a fake openssl and a PATH of only the tools it needs."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        self.log = os.path.join(self.tmp, "used.log")
        for t in TOOLS:
            self._wrap(t, shutil.which(t))
        self._wrap("python3", PYTHON)
        self._script("openssl", FAKE_OPENSSL)
        self.targets = os.path.join(self.tmp, "tls-targets.txt")
        with open(self.targets, "w") as f:
            f.write("pq.example.test:443\nclassic.example.test:8443\n")

    def _script(self, name, body):
        p = os.path.join(self.bin, name)
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, 0o755)

    def _wrap(self, name, real):
        self.assertTrue(real, "%s is needed to run this test" % name)
        self._script(name, '#!/bin/sh\nexec "%s" "$@"\n' % real)

    def _fake_timeout(self, name):
        self._script(name, FAKE_TIMEOUT % (BASH, self.log))

    def _used(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [os.path.basename(line.split()[0]) for line in f]

    def run_pq_check(self, script=PQ_CHECK, **env_extra):
        env = {"PATH": self.bin, "HOME": self.tmp, **env_extra}
        return subprocess.run([BASH, script, self.targets], env=env,
                              capture_output=True, text=True, timeout=60)


class PqCheckTimeout(PqCheckBase):
    def test_linux_timeout_output_unchanged(self):
        self._fake_timeout("timeout")
        self._fake_timeout("gtimeout")
        r = self.run_pq_check()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, LINUX_CSV)
        self.assertEqual(set(self._used()), {"timeout"})
        with open(self.log) as f:
            self.assertIn("timeout 15", f.read())

    def test_macos_with_coreutils_uses_gtimeout(self):
        self._fake_timeout("gtimeout")
        r = self.run_pq_check()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, LINUX_CSV)
        self.assertEqual(set(self._used()), {"gtimeout"})

    def test_macos_without_coreutils_uses_perl(self):
        self._wrap("perl", shutil.which("perl"))
        r = self.run_pq_check()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, LINUX_CSV)
        self.assertEqual(self._used(), [])

    def test_no_time_limit_tool_is_an_error_without_results(self):
        r = self.run_pq_check()
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("example.test", r.stdout)
        self.assertIn("coreutils", r.stderr)
        self.assertIn("perl", r.stderr)

    def test_perl_fallback_stops_a_slow_command(self):
        self._wrap("perl", shutil.which("perl"))
        env = {"PATH": self.bin, "HOME": self.tmp}
        start = time.monotonic()
        r = subprocess.run([BASH, "-c", '. "$1"; with_time_limit 1 sleep 10', "x", COMMON],
                           env=env, capture_output=True, text=True, timeout=30)
        self.assertLess(time.monotonic() - start, 5)
        self.assertNotEqual(r.returncode, 0)

    def test_runs_through_a_symlink(self):
        self._fake_timeout("timeout")
        self._wrap("readlink", shutil.which("readlink"))
        links = os.path.join(self.tmp, "links")
        os.mkdir(links)
        os.symlink(os.path.join(links, "pq-check.sh"), os.path.join(links, "pq"))
        os.symlink(PQ_CHECK, os.path.join(links, "pq-check.sh"))
        r = self.run_pq_check(os.path.join(links, "pq"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, LINUX_CSV)

    def test_copy_without_common_sh_fails_without_results(self):
        self._fake_timeout("timeout")
        copy = os.path.join(self.tmp, "pq-check.sh")
        shutil.copy(PQ_CHECK, copy)
        r = self.run_pq_check(copy)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertIn("common.sh", r.stderr)

    def test_old_openssl_is_reported_before_missing_time_limit_tool(self):
        self._script("openssl", "#!/bin/sh\necho 'OpenSSL 3.0.2 15 Mar 2022'\n")
        r = self.run_pq_check()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertIn("OpenSSL 3.5 or newer", r.stderr)
        self.assertNotIn("coreutils", r.stderr)

    def test_last_target_without_trailing_newline_is_checked(self):
        self._fake_timeout("timeout")
        with open(self.targets, "w") as f:
            f.write("pq.example.test:443\nclassic.example.test:8443")
        r = self.run_pq_check()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, LINUX_CSV)


class PqCheckUnknown(PqCheckBase):
    """Only a TLS alert means the server refused post-quantum key exchange (issue #6)."""

    def test_no_clear_answer_is_unknown_with_the_reason(self):
        self._wrap("perl", shutil.which("perl"))
        with open(self.targets, "w") as f:
            f.write("classic.example.test:8443\nslow.example.test:443\nreset.example.test:443\n"
                    "closed.example.test:443\n")
        start = time.monotonic()
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(time.monotonic() - start, 8)
        self.assertEqual(r.stdout,
                         HEADER +
                         "classic.example.test:8443,no,X25519," + REFUSED_ALL + ",,,,\n"
                         "slow.example.test:443,unknown,,timed out,,,,\n"
                         "reset.example.test:443,unknown,X25519,connection reset,,,,\n"
                         "closed.example.test:443,unknown,,connection refused,,,,\n")

    def test_unreachable_host_gets_one_post_quantum_offer_and_one_classical_one(self):
        self._wrap("perl", shutil.which("perl"))
        calls = os.path.join(self.tmp, "calls.log")
        with open(self.targets, "w") as f:
            f.write("slow.example.test:443\nclosed.example.test:443\nnowhere.example.test:443\n"
                    "reset.example.test:443\n")
        start = time.monotonic()
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="1", FAKE_OPENSSL_CALLS=calls)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual(r.stdout,
                         HEADER +
                         "slow.example.test:443,unknown,,timed out,,,,\n"
                         "closed.example.test:443,unknown,,connection refused,,,,\n"
                         "nowhere.example.test:443,unknown,,name not found,,,,\n"
                         "reset.example.test:443,unknown,X25519,connection reset,,,,\n")
        with open(calls) as f:
            # A reset is not "unreachable": each post-quantum group is tried, then the default handshake.
            self.assertEqual(f.read().splitlines(),
                             # A time out on the first try may be a server that breaks on
                             # post-quantum offers, so the classical offer is tried too.
                             ["slow.example.test:443 -groups X25519MLKEM768",
                              "slow.example.test:443 -groups X25519:P-256:P-384",
                              "closed.example.test:443 -groups X25519MLKEM768",
                              "nowhere.example.test:443 -groups X25519MLKEM768"] +
                             ["reset.example.test:443 -groups " + g for g in PQ_GROUPS] +
                             ["reset.example.test:443"])

    def test_only_no_shared_group_alerts_mean_refused(self):
        self._fake_timeout("timeout")
        with open(self.targets, "w") as f:
            f.write("insecure.example.test:443\nillegal.example.test:443\nsni.example.test:443\n"
                    "denied.example.test:443\n")
        r = self.run_pq_check()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout,
                         HEADER +
                         "insecure.example.test:443,no,X25519," + REFUSED_ALL + ",,,,\n"
                         "illegal.example.test:443,no,X25519," + REFUSED_ALL + ",,,,\n"
                         "sni.example.test:443,unknown,X25519,server alert: unrecognized name,,,,\n"
                         "denied.example.test:443,unknown,X25519,server alert: access denied,,,,\n")

    def test_time_limit_can_be_changed(self):
        self._fake_timeout("timeout")
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="3")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(self.log) as f:
            self.assertIn("timeout 3", f.read())

    def test_bad_time_limit_is_an_error_without_results(self):
        self._fake_timeout("timeout")
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="soon")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")
        self.assertIn("PQ_CHECK_TIMEOUT", r.stderr)


class PqCheckDh(PqCheckBase):
    """Diffie-Hellman keeps its key size, such as DH-2048 (issue #8)."""

    def run_targets(self, *targets, **env_extra):
        self._fake_timeout("timeout")
        with open(self.targets, "w") as f:
            f.write("".join(t + "\n" for t in targets))
        r = self.run_pq_check(**env_extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_dh_default_group_keeps_its_size(self):
        self.assertEqual(self.run_targets("dhe.example.test:443", "olddhe.example.test:443"),
                         HEADER +
                         "dhe.example.test:443,no,DH-2048,server chose another key exchange,,,,\n"
                         "olddhe.example.test:443,no,DH-2048,server chose another key exchange,,,,\n")

    def test_ecdh_gets_no_second_try(self):
        calls = os.path.join(self.tmp, "calls.log")
        self.assertEqual(self.run_targets("ecdhe.example.test:443", FAKE_OPENSSL_CALLS=calls),
                         HEADER +
                         "ecdhe.example.test:443,no,prime256v1,server chose another key exchange,,,,\n")
        with open(calls) as f:
            self.assertEqual(f.read().splitlines(), ["ecdhe.example.test:443 -groups X25519MLKEM768",
                                                     "ecdhe.example.test:443"])

    def test_ecdh_default_group_keeps_its_curve(self):
        # Issue #9: "ECDH, prime256v1, 256 bits" is recorded as prime256v1, in both the form
        # OpenSSL 3 prints ("Peer Temp Key") and the older one ("Server Temp Key").
        self.assertEqual(self.run_targets("ecdhe.example.test:443", "oldecdhe.example.test:443"),
                         HEADER +
                         "ecdhe.example.test:443,no,prime256v1,server chose another key exchange,,,,\n"
                         "oldecdhe.example.test:443,no,secp384r1,server chose another key exchange,,,,\n")

    def test_ecdh_on_an_unnamed_curve_stays_ecdh(self):
        # OpenSSL prints "?" for a curve it has no name for. "?" is no curve name, so the group
        # stays ECDH.
        self.assertEqual(self.run_targets("anonecdhe.example.test:443"),
                         HEADER +
                         "anonecdhe.example.test:443,no,ECDH,server chose another key exchange,,,,\n")

    def test_dh_key_too_small_is_read_with_a_second_try(self):
        calls = os.path.join(self.tmp, "calls.log")
        self.assertEqual(self.run_targets("weakdh.example.test:443", "dhe.example.test:443",
                                          FAKE_OPENSSL_CALLS=calls),
                         HEADER +
                         "weakdh.example.test:443,no,DH-1024,server chose another key exchange,"
                         "client refused the key as too small; size read at security level 0,,,\n"
                         "dhe.example.test:443,no,DH-2048,server chose another key exchange,,,,\n")
        with open(calls) as f:
            self.assertEqual(f.read().splitlines(),
                             ["weakdh.example.test:443 -groups X25519MLKEM768", "weakdh.example.test:443",
                              "weakdh.example.test:443 -no_tls1_3 kDHE:@SECLEVEL=0",
                              "dhe.example.test:443 -groups X25519MLKEM768", "dhe.example.test:443"])

    def test_rsa_key_exchange_is_recorded_with_its_key_size(self):
        # Issue #11: no group line, and the agreed cipher's key exchange is RSA.
        calls = os.path.join(self.tmp, "calls.log")
        self.assertEqual(self.run_targets("rsakx.example.test:443", "rsakx1024.example.test:443",
                                          FAKE_OPENSSL_CALLS=calls),
                         HEADER +
                         "rsakx.example.test:443,no,RSA-2048,server chose another key exchange,,,,\n"
                         "rsakx1024.example.test:443,no,RSA-1024,server chose another key exchange,,,,\n")
        with open(calls) as f:
            self.assertEqual(f.read().splitlines(),
                             ["rsakx.example.test:443 -groups X25519MLKEM768", "rsakx.example.test:443",
                              "rsakx1024.example.test:443 -groups X25519MLKEM768",
                              "rsakx1024.example.test:443"])

    def test_rsa_key_exchange_over_tls_1_0_and_1_1_is_recorded(self):
        self.assertEqual(self.run_targets("rsakx10.example.test:443", "rsakx11.example.test:443"),
                         HEADER +
                         "rsakx10.example.test:443,no,RSA-2048,server chose another key exchange,,,,\n"
                         "rsakx11.example.test:443,no,RSA-2048,server chose another key exchange,,,,\n")

    def test_cipher_hidden_by_local_security_level_is_still_looked_up(self):
        # Plain "ciphers -v AES128-SHA" fails; "AES128-SHA:@SECLEVEL=0" lists it as Kx=RSA.
        self.assertEqual(self.run_targets("legacy.example.test:443"),
                         HEADER + "legacy.example.test:443,no,RSA-2048,server chose another key exchange,,,,\n")

    def test_failing_exit_from_ciphers_does_not_hide_a_listed_cipher(self):
        self.assertEqual(self.run_targets("exitrsa.example.test:443"),
                         HEADER + "exitrsa.example.test:443,no,RSA-2048,server chose another key exchange,,,,\n")

    def test_missing_group_line_alone_is_not_rsa(self):
        # The cipher's key exchange is DHE, so a missing temp key line says nothing about RSA.
        self.assertEqual(self.run_targets("nogroup.example.test:443"),
                         HEADER + "nogroup.example.test:443,no,,server chose another key exchange,,,,\n")

    def test_ecdhe_and_dhe_are_not_recorded_as_rsa(self):
        self.assertEqual(self.run_targets("ecdhe.example.test:443", "dhe.example.test:443"),
                         HEADER +
                         "ecdhe.example.test:443,no,prime256v1,server chose another key exchange,,,,\n"
                         "dhe.example.test:443,no,DH-2048,server chose another key exchange,,,,\n")


class PqCheckGroups(PqCheckBase):
    """Every post-quantum group OpenSSL can offer is tried, one per handshake (issue #10)."""

    def run_targets(self, *targets, **env_extra):
        self._fake_timeout("timeout")
        self.calls = os.path.join(self.tmp, "calls.log")
        with open(self.targets, "w") as f:
            f.write("".join(t + "\n" for t in targets))
        r = self.run_pq_check(FAKE_OPENSSL_CALLS=self.calls, **env_extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def offered(self, host):
        """The groups offered to HOST, in order; None for the default handshake."""
        with open(self.calls) as f:
            calls = [line.split() for line in f.read().splitlines()]
        return [c[2] if len(c) > 2 and c[1] == "-groups" else None for c in calls if c[0] == host]

    def test_server_accepting_only_one_group_is_yes_with_that_group(self):
        for g in PQ_GROUPS:
            host = "only-%s.example.test:443" % g
            self.assertEqual(self.run_targets(host), HEADER + "%s,yes,X25519,,,%s,,\n" % (host, g))
            # X25519MLKEM768, the other hybrids, then pure ML-KEM strongest first, stopping at the accepted group.
            self.assertEqual(self.offered(host), PQ_GROUPS[:PQ_GROUPS.index(g) + 1] + [None])
            os.remove(self.calls)

    def test_refusing_every_group_is_no_after_trying_them_all(self):
        self.assertEqual(self.run_targets("classic.example.test:443"),
                         HEADER + "classic.example.test:443,no,X25519," + REFUSED_ALL + ",,,,\n")
        self.assertEqual(self.offered("classic.example.test:443"), PQ_GROUPS + [None])

    def test_only_listed_post_quantum_groups_are_offered(self):
        out = self.run_targets("classic.example.test:443",
                               FAKE_TLS_GROUPS="x25519:MLKEM1024:secp256r1:X25519MLKEM768")
        self.assertEqual(out, HEADER + "classic.example.test:443,no,X25519,"
                         "refused every post-quantum group OpenSSL 3.5.0 could offer (2),,,,\n")
        self.assertEqual(self.offered("classic.example.test:443"), ["X25519MLKEM768", "MLKEM1024", None])

    FALLBACK = "refused X25519MLKEM768; could not read OpenSSL's group list"

    def check_fallback(self, **env_extra):
        self._fake_timeout("timeout")
        self.calls = os.path.join(self.tmp, "calls.log")
        with open(self.targets, "w") as f:
            f.write("classic.example.test:443\nonly-MLKEM768.example.test:443\npq.example.test:443\n")
        r = self.run_pq_check(FAKE_OPENSSL_CALLS=self.calls, **env_extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, HEADER +
                         "classic.example.test:443,no,X25519," + self.FALLBACK + ",,,,\n"
                         "only-MLKEM768.example.test:443,no,X25519," + self.FALLBACK + ",,,,\n"
                         "pq.example.test:443,yes,X25519,,,X25519MLKEM768,,\n")
        self.assertEqual(self.offered("classic.example.test:443"), ["X25519MLKEM768", None])
        self.assertIn("warning:", r.stderr)
        self.assertIn("only X25519MLKEM768", r.stderr)

    def test_listing_failure_falls_back_to_x25519mlkem768_with_a_warning(self):
        self.check_fallback(FAKE_TLS_GROUPS="fail")

    def test_python_without_pqcinv_falls_back_to_x25519mlkem768_with_a_warning(self):
        self._script("python3", '#!/bin/sh\nexec "%s" -I "$@"\n' % PYTHON)   # -I: no PYTHONPATH
        self.check_fallback()

    def test_a_list_without_post_quantum_groups_falls_back_with_a_warning(self):
        self.check_fallback(FAKE_TLS_GROUPS="x25519:secp256r1")

    def test_group_named_only_on_a_temp_key_line_is_yes(self):
        self.assertEqual(self.run_targets("tempkey.example.test:443", "peerkey.example.test:443"),
                         HEADER + "tempkey.example.test:443,yes,X25519,,,X25519MLKEM768,,\n"
                         "peerkey.example.test:443,yes,X25519,,,X25519MLKEM768,,\n")

    def test_tls12_server_gets_one_offer(self):
        # Finishing a handshake without the offered group means TLS 1.2: no group would work.
        self.assertEqual(self.run_targets("dhe.example.test:443"),
                         HEADER + "dhe.example.test:443,no,DH-2048,server chose another key exchange,,,,\n")
        self.assertEqual(self.offered("dhe.example.test:443"), ["X25519MLKEM768", None])

    def test_unreachable_host_gets_one_offer(self):
        self.assertEqual(self.run_targets("closed.example.test:443", "nowhere.example.test:443"),
                         HEADER + "closed.example.test:443,unknown,,connection refused,,,,\n"
                         "nowhere.example.test:443,unknown,,name not found,,,,\n")
        self.assertEqual(self.offered("closed.example.test:443"), ["X25519MLKEM768"])
        self.assertEqual(self.offered("nowhere.example.test:443"), ["X25519MLKEM768"])

    def test_timing_out_after_a_refusal_stops_the_tries_but_not_the_default_handshake(self):
        # The server answered the first try, so it can be reached: a later time out is unclear.
        self._wrap("perl", shutil.which("perl"))
        self.calls = os.path.join(self.tmp, "calls.log")
        with open(self.targets, "w") as f:
            f.write("late.example.test:443\n")
        start = time.monotonic()
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="1", FAKE_OPENSSL_CALLS=self.calls)
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual(r.stdout, HEADER + "late.example.test:443,unknown,X25519,timed out,,,,\n")
        self.assertEqual(self.offered("late.example.test:443"), ["X25519MLKEM768", "SecP256r1MLKEM768", None])

    def test_connection_refused_after_a_refusal_is_unclear_and_the_tries_go_on(self):
        self.assertEqual(self.run_targets("gone.example.test:443"),
                         HEADER + "gone.example.test:443,unknown,X25519,connection refused,,,,\n")
        self.assertEqual(self.offered("gone.example.test:443"), PQ_GROUPS + [None])

    def test_other_alerts_count_as_refused_once_a_group_was_clearly_refused(self):
        # The server answers TLS and rejects each offer: alert 40 for one, decode error for the rest.
        self.assertEqual(self.run_targets("decode.example.test:443", "odd.example.test:443"),
                         HEADER + "decode.example.test:443,no,X25519," + REFUSED_ALL + ",,,,\n"
                         "odd.example.test:443,no,X25519," + REFUSED_ALL + ",,,,\n")
        self.assertEqual(self.offered("decode.example.test:443"), PQ_GROUPS + [None])

    def test_unclear_answer_then_acceptance_is_yes(self):
        self.assertEqual(self.run_targets("oddpq.example.test:443"),
                         HEADER + "oddpq.example.test:443,yes,X25519,,,SecP256r1MLKEM768,,\n")
        self.assertEqual(self.offered("oddpq.example.test:443"), ["X25519MLKEM768", "SecP256r1MLKEM768", None])

    def test_hybrids_keep_openssl_order_before_pure_mlkem(self):
        host = "only-SecP256r1MLKEM768.example.test:443"
        out = self.run_targets(host, FAKE_TLS_GROUPS="MLKEM512:SecP384r1MLKEM1024:SecP256r1MLKEM768")
        self.assertEqual(out, HEADER + host + ",yes,X25519,,,SecP256r1MLKEM768,,\n")
        self.assertEqual(self.offered(host), ["SecP384r1MLKEM1024", "SecP256r1MLKEM768", None])


class PqCheckBreaksOnPq(PqCheckBase):
    """A server that drops or resets post-quantum offers, but answers a classical one (issue #13)."""
    run_targets = PqCheckGroups.run_targets
    offered = PqCheckGroups.offered
    CLASSICAL = "X25519:P-256:P-384"
    BREAKS = "breaks when offered post-quantum key exchange"
    CLASSICAL_ONLY = "agreed only when no post-quantum group was offered"

    def test_reset_or_no_answer_on_every_post_quantum_offer_breaks(self):
        self.assertEqual(self.run_targets("pqreset.example.test:443", "pqmute.example.test:443"),
                         HEADER +
                         "pqreset.example.test:443,no,X25519,%s,%s,,yes,\n" % (self.BREAKS, self.CLASSICAL_ONLY) +
                         "pqmute.example.test:443,no,X25519,%s,%s,,yes,\n" % (self.BREAKS, self.CLASSICAL_ONLY))
        for host in ("pqreset.example.test:443", "pqmute.example.test:443"):
            self.assertEqual(self.offered(host), PQ_GROUPS + [None, self.CLASSICAL])

    def run_with_perl(self, *targets):
        """run_targets, with perl as the time limit tool and one second per handshake."""
        self._wrap("perl", shutil.which("perl"))
        self.calls = os.path.join(self.tmp, "calls.log")
        with open(self.targets, "w") as f:
            f.write("".join(t + "\n" for t in targets))
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="1", FAKE_OPENSSL_CALLS=self.calls)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_time_out_on_the_first_offer_skips_to_the_classical_offer(self):
        # After the classical offer works, X25519MLKEM768 is offered once more: two time outs
        # make it breaks.
        start = time.monotonic()
        out = self.run_with_perl("pqdrop.example.test:443")
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(out, HEADER + "pqdrop.example.test:443,no,X25519,%s,%s,,yes,\n"
                         % (self.BREAKS, self.CLASSICAL_ONLY))
        self.assertEqual(self.offered("pqdrop.example.test:443"),
                         ["X25519MLKEM768", self.CLASSICAL, "X25519MLKEM768"])

    def test_a_small_post_quantum_offer_that_gets_through_is_yes_and_still_breaks(self):
        self.assertEqual(self.run_targets("pqreset512.example.test:443"),
                         HEADER + "pqreset512.example.test:443,yes,X25519,,%s,MLKEM512,yes,\n"
                         % self.CLASSICAL_ONLY)
        self.assertEqual(self.offered("pqreset512.example.test:443"), PQ_GROUPS + [None, self.CLASSICAL])

    def test_a_post_quantum_offer_that_gets_through_on_a_second_try_is_yes(self):
        # The first X25519MLKEM768 offer timed out, so the default handshake was skipped; the
        # classical offer worked, so X25519MLKEM768 is offered once more before calling it breaks.
        out = self.run_with_perl("pqflaky.example.test:443")
        self.assertEqual(out, HEADER + "pqflaky.example.test:443,yes,X25519,,,X25519MLKEM768,,\n")
        self.assertEqual(self.offered("pqflaky.example.test:443"),
                         ["X25519MLKEM768", self.CLASSICAL, "X25519MLKEM768"])

    def test_a_post_quantum_offer_refused_on_a_second_try_is_no(self):
        # The server answers the second X25519MLKEM768 offer with a "no shared group" alert, so it
        # does not break on post-quantum offers: each group is offered, as normal.
        out = self.run_with_perl("pqflakyno.example.test:443")
        self.assertEqual(out, HEADER + "pqflakyno.example.test:443,no,X25519," + REFUSED_ALL + ",,,,\n")
        self.assertEqual(self.offered("pqflakyno.example.test:443"),
                         ["X25519MLKEM768", self.CLASSICAL] + PQ_GROUPS)

    def test_other_alert_to_every_post_quantum_offer_breaks(self):
        # A decode error is no "no shared group" alert: a box in front of the server may send it
        # for a large first message.
        self.assertEqual(self.run_targets("pqdecode.example.test:443"),
                         HEADER + "pqdecode.example.test:443,no,X25519,%s,%s,,yes,\n"
                         % (self.BREAKS, self.CLASSICAL_ONLY))
        self.assertEqual(self.offered("pqdecode.example.test:443"), PQ_GROUPS + [None, self.CLASSICAL])

    def test_too_small_dh_key_on_the_classical_offer_is_read_and_breaks(self):
        self.assertEqual(self.run_targets("pqweakdh.example.test:443"),
                         HEADER + "pqweakdh.example.test:443,no,DH-1024,%s,%s; client refused the key as "
                         "too small; size read at security level 0,,yes,\n" % (self.BREAKS, self.CLASSICAL_ONLY))

    def test_time_out_on_the_classical_offer_too_is_unreachable(self):
        out = self.run_with_perl("slow.example.test:443")
        self.assertEqual(out, HEADER + "slow.example.test:443,unknown,,timed out,,,,\n")
        self.assertEqual(self.offered("slow.example.test:443"), ["X25519MLKEM768", self.CLASSICAL])

    def test_no_classical_offer_when_the_server_answered_or_the_normal_handshake_agreed(self):
        # nogroup.* answers the first offer, but the normal handshake shows no group;
        # reset.* resets every offer, but the normal handshake agrees on X25519.
        self.run_targets("nogroup.example.test:443", "reset.example.test:443", "classic.example.test:443",
                         "closed.example.test:443")
        with open(self.calls) as f:
            self.assertNotIn(self.CLASSICAL, f.read())


class PqCheckOpenSsl4(PqCheckBase):
    """OpenSSL 4 says a handshake agreed on no group differently from OpenSSL 3 (issue #46)."""

    # The kinds of server the fake openssl plays, each with its own way of ending a handshake: every
    # one that refuses or alerts (where "agreed on no group" is printed), and the others for contrast.
    # Those that never answer are left out: they print nothing for any version and only slow it down.
    HOSTS = ["pq", "classic", "only-MLKEM768", "only-MLKEM1024", "insecure", "illegal", "sni", "denied", "badcert",
             "odd", "oddpq", "decode", "gone", "reset", "closed", "nowhere",
             "pqreset", "pqmute", "pqreset512", "pqdecode", "pqweakdh",
             "dhe", "ecdhe", "anonecdhe", "weakdh", "rsakx", "nogroup", "tempkey", "peerkey"]

    def run_as(self, **env_extra):
        self._fake_timeout("timeout")
        with open(self.targets, "w") as f:
            f.write("".join("%s.example.test:443\n" % h for h in self.HOSTS))
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="1", **env_extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_every_server_gets_the_same_result_with_openssl_3_and_4(self):
        three = self.run_as()
        four = self.run_as(FAKE_OPENSSL_4="1").replace("OpenSSL 4.1.1", "OpenSSL 3.5.0")
        self.assertEqual(four.splitlines(), three.splitlines())

    def test_a_handshake_that_agreed_on_nothing_records_no_group(self):
        self.assertNotIn(",0,", self.run_as(FAKE_OPENSSL_4="1"))


class WithTimeLimit(unittest.TestCase):
    """with_time_limit from common.sh, run with only perl to limit time (macOS without coreutils)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        for t in TOOLS + ["sh", "perl"]:
            real = shutil.which(t)
            self.assertTrue(real, "%s is needed to run this test" % t)
            self._script(t, '#!/bin/sh\nexec "%s" "$@"\n' % real)

    def _script(self, name, body):
        p = os.path.join(self.bin, name)
        with open(p, "w") as f:
            f.write(body)
        os.chmod(p, 0o755)

    def run_bash(self, snippet):
        """Run snippet in bash after sourcing common.sh; return (result, seconds)."""
        env = {"PATH": self.bin, "HOME": self.tmp}
        start = time.monotonic()
        r = subprocess.run([BASH, "-c", '. "$1"; ' + snippet, "x", COMMON],
                           env=env, capture_output=True, text=True, timeout=30)
        return r, time.monotonic() - start

    def test_exit_status_passes_through(self):
        r, _ = self.run_bash('with_time_limit 5 sh -c "echo hi; exit 3"; echo "status $?"')
        self.assertEqual(r.stdout, "hi\nstatus 3\n", r.stderr)

    def test_timeout_gives_124(self):
        r, secs = self.run_bash('with_time_limit 1 sleep 10; echo "status $?"')
        self.assertEqual(r.stdout, "status 124\n", r.stderr)
        self.assertLess(secs, 4)

    def test_stops_grandchildren_that_hold_the_pipe_open(self):
        # The wrapper forks sleep (no exec), like an OPENSSL wrapper script would.
        self._script("slow-wrapper", "#!/bin/sh\nsleep 4\necho finished\n")
        r, secs = self.run_bash('with_time_limit 1 slow-wrapper | cat')
        self.assertLess(secs, 2.5, r.stderr)
        self.assertNotIn("finished", r.stdout)

    def test_stops_a_command_that_ignores_sigalrm(self):
        r, secs = self.run_bash('with_time_limit 1 sh -c \'trap "" ALRM; sleep 3\'; echo "status $?"')
        self.assertLess(secs, 2.5, r.stderr)
        self.assertEqual(r.stdout, "status 124\n")

    def test_ctrl_c_stops_the_command(self):
        # Ctrl-C sends INT to the terminal's foreground group: bash and perl, but not the
        # command, which perl put in a group of its own. perl must pass INT on.
        env = {"PATH": self.bin, "HOME": self.tmp}
        p = subprocess.Popen([BASH, "-c", '. "$1"; with_time_limit 20 sleep 10 | cat', "x", COMMON],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
        time.sleep(0.5)
        start = time.monotonic()
        os.killpg(p.pid, signal.SIGINT)
        p.communicate(timeout=30)   # returns once nothing holds the pipe open
        self.assertLess(time.monotonic() - start, 2)

    def test_rejects_secs_that_are_not_a_positive_whole_number(self):
        for secs in ["0", "-1", "1.5", "abc", "", "1s"]:
            r, _ = self.run_bash('with_time_limit "%s" sh -c "echo ran"; echo "status $?"' % secs)
            self.assertEqual(r.stdout, "status 125\n", "SECS=%r: %s" % (secs, r.stderr))
            self.assertIn("whole number", r.stderr)

    def test_rejects_bad_secs_with_gnu_timeout_too(self):
        self._script("timeout", '#!/bin/sh\nshift\nexec "$@"\n')
        r, _ = self.run_bash('with_time_limit 1.5 sh -c "echo ran"; echo "status $?"')
        self.assertEqual(r.stdout, "status 125\n", r.stderr)

    def test_no_tool_returns_125_instead_of_exiting(self):
        os.remove(os.path.join(self.bin, "perl"))
        r, _ = self.run_bash('with_time_limit 1 sh -c "echo ran"; echo "status $?"')
        self.assertEqual(r.stdout, "status 125\n")
        self.assertIn("coreutils", r.stderr)


class ScanNetworkWhenPqCheckFails(unittest.TestCase):
    """scan-network.sh keeps whatever rows pq-check.sh wrote before it failed."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        net = os.path.join(self.tmp, "collectors", "02-network")
        os.makedirs(net)
        shutil.copy(COMMON, os.path.join(self.tmp, "collectors"))
        shutil.copy(SCAN_NETWORK, net)
        self.pq_check = os.path.join(net, "pq-check.sh")
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        self._script(os.path.join(self.bin, "nmap"),
                     '#!/bin/sh\nwhile [ "$1" != -oX ]; do shift; done\n'
                     'printf \'<?xml version="1.0"?>\\n<nmaprun></nmaprun>\\n\' > "$2"\n')
        self.results = os.path.join(self.tmp, "results")
        self.config = os.path.join(self.tmp, "config.env")
        with open(self.config, "w") as f:
            f.write('SCAN_I_HAVE_PERMISSION=yes\nRESULTS_DIR="%s"\nSCAN_RANGES=127.0.0.1\n'
                    'SCAN_PORTS=443\nTESTSSL=no-such-testssl\n' % self.results)

    def _script(self, path, body):
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, 0o755)

    def run_scan(self, pq_check_output):
        self._script(self.pq_check, "#!/bin/sh\nprintf '%s'\necho 'pq-check: broke' >&2\nexit 1\n"
                     % pq_check_output)
        env = {"PATH": self.bin + ":/usr/bin:/bin", "HOME": self.tmp, "PQCINV_CONFIG": self.config,
               "PYTHONPATH": ROOT}
        r = subprocess.run([BASH, os.path.join(self.tmp, "collectors", "02-network", "scan-network.sh")],
                           env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("pq-check.sh failed (see above)", r.stderr)
        self.assertNotIn("did not run", r.stderr)
        return os.path.join(self.results, "02-network", "pq-check.csv")

    def test_keeps_rows_written_before_the_failure(self):
        csv = self.run_scan("target,pq_hybrid_accepted,default_group\\na.test:443,yes,X25519\\n")
        with open(csv) as f:
            self.assertEqual(f.read(), "target,pq_hybrid_accepted,default_group\na.test:443,yes,X25519\n")

    def test_removes_a_file_with_only_the_header(self):
        csv = self.run_scan("target,pq_hybrid_accepted,default_group\\n")
        self.assertFalse(os.path.exists(csv))

    def test_removes_an_empty_file(self):
        csv = self.run_scan("")
        self.assertFalse(os.path.exists(csv))


if __name__ == "__main__":
    unittest.main()
