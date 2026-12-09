"""pq-check.sh must cap each handshake's run time on Linux and on macOS (issue #3).

Each test runs pq-check.sh with a PATH that holds only the tools it needs, a fake
openssl, and whichever time limit tool the case is about.
"""
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PQ_CHECK = os.path.join(ROOT, "collectors", "02-network", "pq-check.sh")
SCAN_NETWORK = os.path.join(ROOT, "collectors", "02-network", "scan-network.sh")
COMMON = os.path.join(ROOT, "collectors", "common.sh")
BASH = shutil.which("bash") or "/bin/bash"

TOOLS = ["bash", "grep", "sed", "cut", "head", "awk", "cat", "dirname", "sleep"]

# Speaks just enough of "openssl version" and "openssl s_client", with OpenSSL 3.6's messages.
# Hosts named classic.* refuse the hybrid group with a TLS alert (handshake failure), as do
# insecure.* (insufficient security) and illegal.* (illegal parameter); sni.* and denied.* send
# alerts that do not mean "no shared group" (unrecognized name, access denied). For the
# hybrid-only handshake, slow.* never answers, reset.* resets the connection and closed.* has
# nothing listening.
# TLS 1.2 servers: dhe.* uses 2048-bit DHE (OpenSSL 3.x prints "Peer Temp Key"), olddhe.* the
# same as older OpenSSL prints it ("Server Temp Key"), ecdhe.* uses ECDHE on P-256, oldecdhe.*
# ECDHE on P-384 as older OpenSSL prints it, anonecdhe.* ECDHE on a curve OpenSSL has no name
# for ("ECDH, ?, 256 bits"), and weakdh.* uses 1024-bit DHE, which OpenSSL refuses ("dh key too
# small") unless the cipher string has @SECLEVEL=0.
FAKE_OPENSSL = """#!%s
if [ "$1" = version ]; then echo "OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)"; exit 0; fi
pq=no; host=; cipher=; no13=
while [ $# -gt 0 ]; do
  case "$1" in
    -groups) [ "$2" = X25519MLKEM768 ] && pq=yes; shift ;;
    -connect) host="$2"; shift ;;
    -cipher) cipher="$2"; shift ;;
    -no_tls1_3) no13=" -no_tls1_3" ;;
  esac
  shift
done
[ -n "${FAKE_OPENSSL_CALLS:-}" ] && echo "$host$no13${cipher:+ $cipher}" >> "$FAKE_OPENSSL_CALLS"
case "$host" in
  dhe.*|olddhe.*|ecdhe.*|oldecdhe.*|anonecdhe.*)
    case "$host" in
      dhe.*) echo "Peer Temp Key: DH, 2048 bits"; c=DHE-RSA-AES128-GCM-SHA256 ;;
      olddhe.*) echo "Server Temp Key: DH, 2048 bits"; c=DHE-RSA-AES128-GCM-SHA256 ;;
      ecdhe.*) echo "Peer Temp Key: ECDH, prime256v1, 256 bits"; c=ECDHE-RSA-AES128-GCM-SHA256 ;;
      oldecdhe.*) echo "Server Temp Key: ECDH, secp384r1, 384 bits"; c=ECDHE-RSA-AES128-GCM-SHA256 ;;
      anonecdhe.*) echo "Peer Temp Key: ECDH, ?, 256 bits"; c=ECDHE-RSA-AES128-GCM-SHA256 ;;
    esac
    echo "New, TLSv1.2, Cipher is $c"; exit 0 ;;
  weakdh.*)
    case "$cipher" in
      *@SECLEVEL=0*)
        echo "Peer Temp Key: DH, 1024 bits"; echo "New, TLSv1.2, Cipher is DHE-RSA-AES128-GCM-SHA256"; exit 0 ;;
    esac
    echo "40E7:error:0A00018A:SSL routines:tls_process_ske_dhe:dh key too small:ssl/statem/statem_clnt.c:2355:" >&2
    echo "New, (NONE), Cipher is (NONE)"; exit 1 ;;
esac
if [ "$pq" = yes ]; then
  case "$host" in
    classic.*)
      echo "CONNECTED(00000003)"; echo "Negotiated TLS1.3 group: <NULL>"
      echo "40E7:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:918:SSL alert number 40" >&2
      exit 1 ;;
    insecure.*|illegal.*|sni.*|denied.*)
      case "$host" in
        insecure.*) n=71; why="tlsv1 alert insufficient security"; code=42F ;;
        illegal.*) n=47; why="ssl/tls alert illegal parameter"; code=417 ;;
        sni.*) n=112; why="tlsv1 unrecognized name"; code=458 ;;
        denied.*) n=49; why="tlsv1 alert access denied"; code=419 ;;
      esac
      echo "CONNECTED(00000003)"; echo "Negotiated TLS1.3 group: <NULL>"
      echo "40E7:error:0A000$code:SSL routines:ssl3_read_bytes:$why:ssl/record/rec_layer_s3.c:918:SSL alert number $n" >&2
      exit 1 ;;
    slow.*) sleep 5; exit 1 ;;
    reset.*) echo "CONNECTED(00000003)"; echo "write:errno=104" >&2; exit 1 ;;
    closed.*)
      echo "40E7:error:8000006F:system library:BIO_connect:Connection refused:crypto/bio/bio_sock2.c:183:calling connect()" >&2
      echo "connect:errno=111" >&2; exit 1 ;;
    nowhere.*)
      echo "40E7:error:10000080:BIO routines:BIO_lookup_ex:system lib:crypto/bio/bio_addr.c:741:nodename nor servname provided, or not known" >&2
      echo "connect:errno=0" >&2; exit 1 ;;
  esac
  echo "Negotiated TLS1.3 group: X25519MLKEM768"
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

LINUX_CSV = (
    "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
    "pq.example.test:443,yes,X25519,,\n"
    "classic.example.test:8443,no,X25519,server refused,\n"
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
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "classic.example.test:8443,no,X25519,server refused,\n"
                         "slow.example.test:443,unknown,,timed out,\n"
                         "reset.example.test:443,unknown,X25519,connection reset,\n"
                         "closed.example.test:443,unknown,,connection refused,\n")

    def test_unreachable_host_gets_one_handshake_not_two(self):
        self._wrap("perl", shutil.which("perl"))
        calls = os.path.join(self.tmp, "calls.log")
        with open(self.targets, "w") as f:
            f.write("slow.example.test:443\nclosed.example.test:443\nnowhere.example.test:443\n"
                    "reset.example.test:443\n")
        start = time.monotonic()
        r = self.run_pq_check(PQ_CHECK_TIMEOUT="2", FAKE_OPENSSL_CALLS=calls)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual(r.stdout,
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "slow.example.test:443,unknown,,timed out,\n"
                         "closed.example.test:443,unknown,,connection refused,\n"
                         "nowhere.example.test:443,unknown,,name not found,\n"
                         "reset.example.test:443,unknown,X25519,connection reset,\n")
        with open(calls) as f:
            self.assertEqual(f.read().split(),
                             ["slow.example.test:443", "closed.example.test:443", "nowhere.example.test:443",
                              "reset.example.test:443", "reset.example.test:443"])

    def test_only_no_shared_group_alerts_mean_refused(self):
        self._fake_timeout("timeout")
        with open(self.targets, "w") as f:
            f.write("insecure.example.test:443\nillegal.example.test:443\nsni.example.test:443\n"
                    "denied.example.test:443\n")
        r = self.run_pq_check()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout,
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "insecure.example.test:443,no,X25519,server refused,\n"
                         "illegal.example.test:443,no,X25519,server refused,\n"
                         "sni.example.test:443,unknown,X25519,server alert: unrecognized name,\n"
                         "denied.example.test:443,unknown,X25519,server alert: access denied,\n")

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
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "dhe.example.test:443,no,DH-2048,server chose another key exchange,\n"
                         "olddhe.example.test:443,no,DH-2048,server chose another key exchange,\n")

    def test_ecdh_gets_no_second_try(self):
        calls = os.path.join(self.tmp, "calls.log")
        self.assertEqual(self.run_targets("ecdhe.example.test:443", FAKE_OPENSSL_CALLS=calls),
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "ecdhe.example.test:443,no,prime256v1,server chose another key exchange,\n")
        with open(calls) as f:
            self.assertEqual(f.read().splitlines(), ["ecdhe.example.test:443", "ecdhe.example.test:443"])

    def test_ecdh_default_group_keeps_its_curve(self):
        # Issue #9: "ECDH, prime256v1, 256 bits" is recorded as prime256v1, in both the form
        # OpenSSL 3 prints ("Peer Temp Key") and the older one ("Server Temp Key").
        self.assertEqual(self.run_targets("ecdhe.example.test:443", "oldecdhe.example.test:443"),
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "ecdhe.example.test:443,no,prime256v1,server chose another key exchange,\n"
                         "oldecdhe.example.test:443,no,secp384r1,server chose another key exchange,\n")

    def test_ecdh_on_an_unnamed_curve_stays_ecdh(self):
        # OpenSSL prints "?" for a curve it has no name for. "?" is no curve name, so the group
        # stays ECDH.
        self.assertEqual(self.run_targets("anonecdhe.example.test:443"),
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "anonecdhe.example.test:443,no,ECDH,server chose another key exchange,\n")

    def test_dh_key_too_small_is_read_with_a_second_try(self):
        calls = os.path.join(self.tmp, "calls.log")
        self.assertEqual(self.run_targets("weakdh.example.test:443", "dhe.example.test:443",
                                          FAKE_OPENSSL_CALLS=calls),
                         "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                         "weakdh.example.test:443,no,DH-1024,server chose another key exchange,"
                         "client refused the key as too small; size read at security level 0\n"
                         "dhe.example.test:443,no,DH-2048,server chose another key exchange,\n")
        with open(calls) as f:
            self.assertEqual(f.read().splitlines(),
                             ["weakdh.example.test:443", "weakdh.example.test:443",
                              "weakdh.example.test:443 -no_tls1_3 kDHE:@SECLEVEL=0",
                              "dhe.example.test:443", "dhe.example.test:443"])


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
