"""pq-check.sh against real servers on 127.0.0.1 (issues #6 and #8).

Only a server that refuses the hybrid group with a TLS alert is "no". A server that never
answers, one that resets the connection, and a port with nothing listening are "unknown".
A TLS 1.2 server with Diffie-Hellman key exchange is recorded with its key size, DH-2048 or
DH-1024, and rated by it.
Needs OpenSSL 3.5 or newer: set OPENSSL, or have it at /opt/homebrew/bin/openssl or on PATH.
"""
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

from pqcinv.classify import classify
from pqcinv.parsers import pqcheck

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PQ_CHECK = os.path.join(ROOT, "collectors", "02-network", "pq-check.sh")
BASH = shutil.which("bash") or "/bin/bash"
HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"


def find_openssl():
    for cand in [os.environ.get("OPENSSL"), "/opt/homebrew/bin/openssl", shutil.which("openssl")]:
        if not cand or not os.path.exists(cand):
            continue
        try:
            ver = subprocess.run([cand, "version"], capture_output=True, text=True, timeout=10).stdout.split()
        except (OSError, subprocess.SubprocessError):
            continue
        nums = ver[1].split(".") if len(ver) > 1 else []
        if len(nums) >= 2 and nums[0].isdigit() and nums[1].isdigit() and \
                (int(nums[0]), int(nums[1])) >= (3, 5):
            return cand
    return None


OPENSSL = find_openssl()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SilentOrResettingServer:
    """Listens on 127.0.0.1. Silent: accepts and never answers. Reset: reads, then resets."""

    def __init__(self, reset):
        self.reset = reset
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.held = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            if not self.reset:
                self.held.append(c)
                continue
            c.settimeout(5)
            try:
                c.recv(1024)
            except OSError:
                pass
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()

    def close(self):
        self.stop.set()
        self.thread.join(5)
        for c in self.held:
            c.close()
        self.sock.close()


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def run_pq_check(self, port, secs="15"):
        targets = os.path.join(self.tmp, "tls-targets.txt")
        with open(targets, "w") as f:
            f.write("127.0.0.1:%d\n" % port)
        env = dict(os.environ, OPENSSL=OPENSSL, PQ_CHECK_TIMEOUT=secs)
        r = subprocess.run([BASH, PQ_CHECK, targets], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith(HEADER), r.stdout)
        return r.stdout[len(HEADER):]

    def start_s_server(self, keyopts, server_args):
        """Run openssl s_server on 127.0.0.1 with a fresh self-signed certificate; return its port."""
        key, cert = os.path.join(self.tmp, "key.pem"), os.path.join(self.tmp, "cert.pem")
        subprocess.run([OPENSSL, "req", "-x509", "-newkey"] + keyopts +
                       ["-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
                       check=True, capture_output=True, timeout=30)
        port = free_port()
        server = subprocess.Popen([OPENSSL, "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", cert,
                                   "-key", key, "-quiet"] + server_args,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait, 10)
        self.addCleanup(server.kill)
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if time.monotonic() > deadline or server.poll() is not None:
                    self.fail("openssl s_server did not start")
                time.sleep(0.1)
        return port

    def test_server_that_refuses_the_hybrid_group_is_no(self):
        port = self.start_s_server(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], ["-groups", "X25519"])
        self.assertEqual(self.run_pq_check(port), "127.0.0.1:%d,no,X25519,server refused,\n" % port)

    def test_tls12_server_that_picks_rsa_key_exchange_is_no(self):
        # The hybrid-only handshake completes, with a key exchange that is not post-quantum.
        port = self.start_s_server(["rsa:2048"], ["-tls1_2", "-cipher", "AES128-GCM-SHA256"])
        self.assertEqual(self.run_pq_check(port),
                         "127.0.0.1:%d,no,,server chose another key exchange,\n" % port)

    def test_server_that_never_answers_is_unknown(self):
        server = SilentOrResettingServer(reset=False)
        self.addCleanup(server.close)
        start = time.monotonic()
        row = self.run_pq_check(server.port, secs="1")
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(row, "127.0.0.1:%d,unknown,,timed out,\n" % server.port)

    def test_server_that_resets_the_connection_is_unknown(self):
        server = SilentOrResettingServer(reset=True)
        self.addCleanup(server.close)
        self.assertEqual(self.run_pq_check(server.port),
                         "127.0.0.1:%d,unknown,,connection reset,\n" % server.port)

    def test_nothing_listening_is_unknown(self):
        port = free_port()
        self.assertEqual(self.run_pq_check(port), "127.0.0.1:%d,unknown,,connection refused,\n" % port)


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLiveDh(unittest.TestCase):
    """TLS 1.2 servers with Diffie-Hellman key exchange (DHE) of 2048 and 1024 bits (issue #8)."""

    @classmethod
    def setUpClass(cls):
        # One RSA certificate and one set of DH parameters per size, for every test here.
        cls.dir = tempfile.mkdtemp()
        cls.key, cls.cert = os.path.join(cls.dir, "key.pem"), os.path.join(cls.dir, "cert.pem")
        cls.dh = {2048: os.path.join(cls.dir, "dh2048.pem"), 1024: os.path.join(cls.dir, "dh1024.pem")}
        try:
            for cmd in ([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key,
                         "-out", cls.cert, "-days", "1", "-subj", "/CN=localhost"],
                        [OPENSSL, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048",
                         "-out", cls.dh[2048]],
                        [OPENSSL, "genpkey", "-genparam", "-algorithm", "DH",
                         "-pkeyopt", "dh_paramgen_prime_len:1024", "-out", cls.dh[1024]]):
                subprocess.run(cmd, check=True, capture_output=True, timeout=120)
        except BaseException:
            shutil.rmtree(cls.dir)
            raise

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def start_dhe_server(self, bits):
        """Run a TLS 1.2 DHE-only s_server on 127.0.0.1 with BITS-bit DH parameters; return its port."""
        port = free_port()
        # The server's own security level would refuse 1024-bit parameters, so lower it.
        cipher = "DHE-RSA-AES128-GCM-SHA256" + (":@SECLEVEL=0" if bits < 2048 else "")
        server = subprocess.Popen([OPENSSL, "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", self.cert,
                                   "-key", self.key, "-quiet", "-tls1_2", "-cipher", cipher,
                                   "-dhparam", self.dh[bits]],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait, 10)
        self.addCleanup(server.kill)
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if time.monotonic() > deadline or server.poll() is not None:
                    self.fail("openssl s_server did not start")
                time.sleep(0.1)
        return port

    def run_pq_check(self, port):
        """Return pq-check.sh's CSV row for 127.0.0.1:PORT, and the path of the whole CSV."""
        targets = os.path.join(self.tmp, "tls-targets.txt")
        with open(targets, "w") as f:
            f.write("127.0.0.1:%d\n" % port)
        env = dict(os.environ, OPENSSL=OPENSSL)
        r = subprocess.run([BASH, PQ_CHECK, targets], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith(HEADER), r.stdout)
        csv = os.path.join(self.tmp, "pq-check.csv")
        with open(csv, "w") as f:
            f.write(r.stdout)
        return r.stdout[len(HEADER):], csv

    def default_group_risk(self, csv):
        return [(f.algorithm, f.risk) for f in classify(pqcheck.parse(csv))
                if f.category == "key_exchange" and (f.attrs or {}).get("default")]

    def test_dhe_2048_is_recorded_with_its_size_and_quantum_vulnerable(self):
        port = self.start_dhe_server(2048)
        row, csv = self.run_pq_check(port)
        self.assertEqual(row, "127.0.0.1:%d,no,DH-2048,server chose another key exchange,\n" % port)
        self.assertEqual(self.default_group_risk(csv), [("DH-2048", "quantum-vulnerable")])

    def test_dhe_1024_is_recorded_with_its_size_and_weak_now(self):
        # OpenSSL's client stops at this key ("dh key too small") without a TLS alert. The server
        # did answer, with DHE instead of the hybrid group, so that is "no"; pq-check.sh tries
        # again, at security level 0 and with DHE only, to read the size.
        port = self.start_dhe_server(1024)
        row, csv = self.run_pq_check(port)
        self.assertEqual(row, "127.0.0.1:%d,no,DH-1024,server chose another key exchange,"
                              "client refused the key as too small; size read at security level 0\n" % port)
        self.assertEqual(self.default_group_risk(csv), [("DH-1024", "weak-now")])


if __name__ == "__main__":
    unittest.main()
