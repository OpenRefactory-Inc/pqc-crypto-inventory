"""pq-check.sh against real servers on 127.0.0.1 (issue #6).

Only a server that refuses the hybrid group with a TLS alert is "no". A server that never
answers, one that resets the connection, and a port with nothing listening are "unknown".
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

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PQ_CHECK = os.path.join(ROOT, "collectors", "02-network", "pq-check.sh")
BASH = shutil.which("bash") or "/bin/bash"
HEADER = "target,pq_hybrid_accepted,default_group,pq_detail\n"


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
        self.assertEqual(self.run_pq_check(port), "127.0.0.1:%d,no,X25519,server refused\n" % port)

    def test_tls12_server_that_picks_rsa_key_exchange_is_no(self):
        # The hybrid-only handshake completes, with a key exchange that is not post-quantum.
        port = self.start_s_server(["rsa:2048"], ["-tls1_2", "-cipher", "AES128-GCM-SHA256"])
        self.assertEqual(self.run_pq_check(port),
                         "127.0.0.1:%d,no,,server chose another key exchange\n" % port)

    def test_server_that_never_answers_is_unknown(self):
        server = SilentOrResettingServer(reset=False)
        self.addCleanup(server.close)
        start = time.monotonic()
        row = self.run_pq_check(server.port, secs="1")
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(row, "127.0.0.1:%d,unknown,,timed out\n" % server.port)

    def test_server_that_resets_the_connection_is_unknown(self):
        server = SilentOrResettingServer(reset=True)
        self.addCleanup(server.close)
        self.assertEqual(self.run_pq_check(server.port),
                         "127.0.0.1:%d,unknown,,connection reset\n" % server.port)

    def test_nothing_listening_is_unknown(self):
        port = free_port()
        self.assertEqual(self.run_pq_check(port), "127.0.0.1:%d,unknown,,connection refused\n" % port)


if __name__ == "__main__":
    unittest.main()
