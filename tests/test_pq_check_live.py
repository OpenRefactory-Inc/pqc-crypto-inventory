"""pq-check.sh against real servers on 127.0.0.1 (issues #6, #8, #9, #10, #11 and #13).

Only a server that refuses the hybrid group with a TLS alert is "no". A server that never
answers, one that resets the connection, and a port with nothing listening are "unknown".
A TLS 1.2 server with Diffie-Hellman key exchange is recorded with its key size, DH-2048 or
DH-1024, and rated by it; one with RSA key exchange with its RSA key size, RSA-2048 or RSA-1024,
rated as RSA key transport. A server with elliptic curve key exchange on P-256, P-384 or P-521 is
recorded with its curve, over TLS 1.3 and TLS 1.2, and rated by it. A server that accepts only
one post-quantum group, hybrid or pure ML-KEM, is "yes" with that group, and rated pq-ready.
A server behind a proxy that drops or resets large first messages, as post-quantum offers are,
breaks on post-quantum offers, and is rated weak-now.
Needs OpenSSL 3.5 or newer: set OPENSSL, or have it at /opt/homebrew/bin/openssl or on PATH.
"""
import os
import shutil
import socket
import struct
import subprocess
import sys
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
HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq,site_name\n"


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


def openssl_major():
    ver = subprocess.run([OPENSSL, "version"], capture_output=True, text=True, timeout=10).stdout.split()[1]
    return int(ver.split(".")[0])


OPENSSL_4 = bool(OPENSSL) and openssl_major() >= 4
# The post-quantum groups OpenSSL 4's client offers in a handshake with no -groups, as seen in
# OpenSSL 4.1.1's ClientHello; OpenSSL 3.5 and 3.6 offer only X25519MLKEM768 (issue #46).
DEFAULT_PQ_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "curveSM2MLKEM768"} if OPENSSL_4 else {"X25519MLKEM768"}


def refused_all():
    """pq_detail for a server that refused every post-quantum group OPENSSL offers. How many it
    offers depends on its version (OpenSSL 4.1 adds curveSM2MLKEM768), so they are counted (issue #46)."""
    ver = subprocess.run([OPENSSL, "version"], capture_output=True, text=True, timeout=10).stdout.split()[1]
    groups = subprocess.run([OPENSSL, "list", "-tls-groups"], capture_output=True, text=True, timeout=10).stdout
    pq = subprocess.run([sys.executable, "-m", "pqcinv", "pq-groups"], input=groups, capture_output=True, text=True,
                        timeout=10, cwd=ROOT).stdout.split()
    return "refused every post-quantum group OpenSSL %s could offer (%d)" % (ver, len(pq))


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


class SizeLimitProxy:
    """Listens on 127.0.0.1 in front of UPSTREAM_PORT. Reads the client's first TLS record; if it is
    larger than LIMIT bytes, it holds the connection without answering (mode "drop") or resets it
    (mode "reset"), as some old load balancers and firewalls do with post-quantum offers.
    Otherwise it forwards both ways."""

    LIMIT = 1200

    def __init__(self, upstream_port, mode):
        self.upstream_port, self.mode = upstream_port, mode
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        self.sizes = []          # the size of each first record seen
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.threads = [threading.Thread(target=self._serve, daemon=True)]
        self.threads[0].start()

    def _keep(self, *socks):
        with self.lock:
            self.conns.extend(socks)

    def _serve(self):
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            self._keep(c)
            t = threading.Thread(target=self._handle, args=(c,), daemon=True)
            self.threads.append(t)
            t.start()

    @staticmethod
    def _read(c, n):
        data = b""
        while len(data) < n:
            chunk = c.recv(n - len(data))
            if not chunk:
                break
            data += chunk
        return data

    def _handle(self, c):
        try:
            c.settimeout(5)
            head = self._read(c, 5)
            body = self._read(c, struct.unpack("!H", head[3:5])[0]) if len(head) == 5 else b""
            first = head + body
            self.sizes.append(len(first))
            if len(first) > self.LIMIT:
                if self.mode == "reset":
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    c.close()
                return          # drop: hold it, unanswered, until close()
            up = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=5)
            self._keep(up)
            up.sendall(first)
            c.settimeout(None)
            up.settimeout(None)
            back = threading.Thread(target=self._pump, args=(up, c), daemon=True)
            self.threads.append(back)
            back.start()
            self._pump(c, up)
        except OSError:
            pass

    @staticmethod
    def _pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        self.stop.set()
        with self.lock:
            for c in self.conns:
                try:
                    c.close()
                except OSError:
                    pass
        self.sock.close()
        for t in list(self.threads):
            t.join(5)


def make_cert(directory, keyopts):
    """Make a self-signed certificate in DIRECTORY with KEYOPTS for -newkey; return (key, cert)."""
    key, cert = os.path.join(directory, "key.pem"), os.path.join(directory, "cert.pem")
    subprocess.run([OPENSSL, "req", "-x509", "-newkey"] + keyopts +
                   ["-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True, timeout=30)
    return key, cert


def start_s_server(test, key, cert, server_args):
    """Run openssl s_server on 127.0.0.1 with KEY, CERT and SERVER_ARGS until TEST ends; return
    its port once it is listening."""
    port = free_port()
    server = subprocess.Popen([OPENSSL, "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", cert,
                               "-key", key, "-quiet"] + server_args,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    test.addCleanup(server.wait, 10)
    test.addCleanup(server.kill)
    deadline = time.monotonic() + 10
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return port
        except OSError:
            if time.monotonic() > deadline or server.poll() is not None:
                test.fail("openssl s_server did not start")
            time.sleep(0.1)


def run_pq_check(test, tmp, port, secs="15"):
    """Run pq-check.sh on 127.0.0.1:PORT, with files in TMP. Return its CSV row and the path of
    the whole CSV."""
    targets = os.path.join(tmp, "tls-targets.txt")
    with open(targets, "w") as f:
        f.write("127.0.0.1:%d\n" % port)
    env = dict(os.environ, OPENSSL=OPENSSL, PQ_CHECK_TIMEOUT=secs)
    r = subprocess.run([BASH, PQ_CHECK, targets], env=env, capture_output=True, text=True, timeout=60)
    test.assertEqual(r.returncode, 0, r.stderr)
    test.assertTrue(r.stdout.startswith(HEADER), r.stdout)
    csv = os.path.join(tmp, "pq-check.csv")
    with open(csv, "w") as f:
        f.write(r.stdout)
    return r.stdout[len(HEADER):], csv


def default_group_risk(csv):
    """The algorithm and risk of the default handshake's key exchange in pq-check.sh's CSV."""
    return [(f.algorithm, f.risk) for f in classify(pqcheck.parse(csv))
            if f.category == "key_exchange" and (f.attrs or {}).get("default")]


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def run_pq_check(self, port, secs="15"):
        return run_pq_check(self, self.tmp, port, secs)[0]

    def start_s_server(self, keyopts, server_args):
        """Run openssl s_server on 127.0.0.1 with a fresh self-signed certificate; return its port."""
        key, cert = make_cert(self.tmp, keyopts)
        return start_s_server(self, key, cert, server_args)

    def test_server_that_refuses_the_hybrid_group_is_no(self):
        port = self.start_s_server(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], ["-groups", "X25519"])
        self.assertEqual(self.run_pq_check(port), "127.0.0.1:%d,no,X25519,%s,,,,\n" % (port, refused_all()))

    def test_server_that_never_answers_is_unknown(self):
        server = SilentOrResettingServer(reset=False)
        self.addCleanup(server.close)
        start = time.monotonic()
        row = self.run_pq_check(server.port, secs="1")
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(row, "127.0.0.1:%d,unknown,,timed out,,,,\n" % server.port)

    def test_server_that_resets_the_connection_is_unknown(self):
        server = SilentOrResettingServer(reset=True)
        self.addCleanup(server.close)
        self.assertEqual(self.run_pq_check(server.port),
                         "127.0.0.1:%d,unknown,,connection reset,,,,\n" % server.port)

    def test_nothing_listening_is_unknown(self):
        port = free_port()
        self.assertEqual(self.run_pq_check(port), "127.0.0.1:%d,unknown,,connection refused,,,,\n" % port)


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLiveDh(unittest.TestCase):
    """TLS 1.2 servers with Diffie-Hellman key exchange (DHE) of 2048 and 1024 bits (issue #8)."""

    @classmethod
    def setUpClass(cls):
        # One RSA certificate and one set of DH parameters per size, for every test here.
        cls.dir = tempfile.mkdtemp()
        cls.dh = {2048: os.path.join(cls.dir, "dh2048.pem"), 1024: os.path.join(cls.dir, "dh1024.pem")}
        try:
            cls.key, cls.cert = make_cert(cls.dir, ["rsa:2048"])
            for cmd in ([OPENSSL, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048",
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
        # The server's own security level would refuse 1024-bit parameters, so lower it.
        cipher = "DHE-RSA-AES128-GCM-SHA256" + (":@SECLEVEL=0" if bits < 2048 else "")
        return start_s_server(self, self.key, self.cert,
                              ["-tls1_2", "-cipher", cipher, "-dhparam", self.dh[bits]])

    def test_dhe_2048_is_recorded_with_its_size_and_quantum_vulnerable(self):
        port = self.start_dhe_server(2048)
        row, csv = run_pq_check(self, self.tmp, port)
        self.assertEqual(row, "127.0.0.1:%d,no,DH-2048,server chose another key exchange,,,,\n" % port)
        self.assertEqual(default_group_risk(csv), [("DH-2048", "quantum-vulnerable")])

    # An OpenSSL 4 server uses 2048-bit DH whatever -dhparam says, so it can't play this server; the
    # fake openssl's weakdh.* covers reading DH-1024 (issue #46).
    @unittest.skipIf(OPENSSL_4, "an OpenSSL 4 server won't use 1024-bit DH parameters")
    def test_dhe_1024_is_recorded_with_its_size_and_weak_now(self):
        # OpenSSL's client stops at this key ("dh key too small") without a TLS alert. The server
        # did answer, with DHE instead of the hybrid group, so that is "no"; pq-check.sh tries
        # again, at security level 0 and with DHE only, to read the size.
        port = self.start_dhe_server(1024)
        row, csv = run_pq_check(self, self.tmp, port)
        self.assertEqual(row, "127.0.0.1:%d,no,DH-1024,server chose another key exchange,"
                              "client refused the key as too small; size read at security level 0,,,\n" % port)
        self.assertEqual(default_group_risk(csv), [("DH-1024", "weak-now")])


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLiveRsa(unittest.TestCase):
    """TLS 1.2 servers with RSA key exchange, with 2048-bit and 1024-bit keys (issue #11)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def check(self, bits, risk):
        key, cert = make_cert(self.tmp, ["rsa:%d" % bits])
        # The server's own security level would refuse a 1024-bit key, so lower it.
        cipher = "AES128-GCM-SHA256" + (":@SECLEVEL=0" if bits < 2048 else "")
        port = start_s_server(self, key, cert, ["-tls1_2", "-cipher", cipher])
        row, csv = run_pq_check(self, self.tmp, port)
        # The hybrid-only handshake completes, with a key exchange that is not post-quantum.
        self.assertEqual(row, "127.0.0.1:%d,no,RSA-%d,server chose another key exchange,,,,\n" % (port, bits))
        self.assertEqual(default_group_risk(csv), [("RSA key transport (%d)" % bits, risk)])

    def test_rsa_2048_is_recorded_with_its_size_and_quantum_vulnerable(self):
        self.check(2048, "quantum-vulnerable")

    def test_rsa_1024_is_recorded_with_its_size_and_weak_now(self):
        # OpenSSL 3's client does not stop at this key: it only fails certificate verification
        # ("EE certificate key too weak"), which s_client ignores, so no second try is needed.
        self.check(1024, "weak-now")


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLiveEcdh(unittest.TestCase):
    """Servers with elliptic curve key exchange on P-256, P-384 and P-521 (issue #9)."""

    @classmethod
    def setUpClass(cls):
        # One P-256 ECDSA certificate for every test here (TLS 1.2 ECDHE-ECDSA needs an EC key).
        cls.dir = tempfile.mkdtemp()
        try:
            cls.key, cls.cert = make_cert(cls.dir, ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        except BaseException:
            shutil.rmtree(cls.dir)
            raise

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def check(self, server_args, curve, algorithm, risk):
        port = start_s_server(self, self.key, self.cert, server_args)
        row, csv = run_pq_check(self, self.tmp, port)
        # The server offers no post-quantum group, so it refuses every one.
        self.assertEqual(row, "127.0.0.1:%d,no,%s,%s,,,,\n" % (port, curve, refused_all()))
        self.assertEqual(default_group_risk(csv), [(algorithm, risk)])

    def test_tls13_p256_is_recorded_with_its_curve_and_ec256(self):
        self.check(["-groups", "P-256"], "prime256v1", "P-256", "ec256")

    def test_tls13_p384_is_recorded_with_its_curve_and_quantum_vulnerable(self):
        self.check(["-groups", "P-384"], "secp384r1", "P-384", "quantum-vulnerable")

    def test_tls13_p521_is_recorded_with_its_curve_and_quantum_vulnerable(self):
        self.check(["-groups", "P-521"], "secp521r1", "P-521", "quantum-vulnerable")

    def test_tls12_ecdhe_p256_is_recorded_with_its_curve_and_ec256(self):
        self.check(["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-groups", "P-256"],
                   "prime256v1", "P-256", "ec256")

    def test_tls12_ecdhe_p384_is_recorded_with_its_curve_and_quantum_vulnerable(self):
        self.check(["-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256", "-groups", "P-384"],
                   "secp384r1", "P-384", "quantum-vulnerable")



@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLiveGroups(unittest.TestCase):
    """Servers that accept only one post-quantum group, which is not X25519MLKEM768 (issue #10)."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        try:
            cls.key, cls.cert = make_cert(cls.dir, ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        except BaseException:
            shutil.rmtree(cls.dir)
            raise

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def check(self, group, algorithm):
        port = start_s_server(self, self.key, self.cert, ["-groups", group])
        row, csv = run_pq_check(self, self.tmp, port)
        # Unless OpenSSL's default client groups include this one (SecP256r1MLKEM768 in OpenSSL 4),
        # the default handshake agrees on nothing and default_group is empty.
        default = group if group in DEFAULT_PQ_GROUPS else ""
        self.assertEqual(row, "127.0.0.1:%d,yes,%s,,,%s,,\n" % (port, default, group))
        got = [(f.algorithm, f.risk) for f in classify(pqcheck.parse(csv))
               if f.category == "key_exchange" and not (f.attrs or {}).get("default")]
        self.assertEqual(got, [(algorithm, "pq-ready")])

    def test_secp256r1mlkem768(self):
        self.check("SecP256r1MLKEM768", "SecP256r1MLKEM768")

    def test_secp384r1mlkem1024(self):
        self.check("SecP384r1MLKEM1024", "SecP384r1MLKEM1024")

    def test_mlkem768(self):
        self.check("MLKEM768", "ML-KEM-768")

    def test_mlkem1024(self):
        self.check("MLKEM1024", "ML-KEM-1024")

    def test_mlkem512(self):
        self.check("MLKEM512", "ML-KEM-512")

    def test_pq_group_is_the_first_accepted_hybrids_before_pure_mlkem_strongest_first(self):
        for server_groups, first in (("MLKEM512:MLKEM1024:SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
                                     ("MLKEM512:MLKEM1024", "MLKEM1024")):
            port = start_s_server(self, self.key, self.cert, ["-groups", server_groups])
            row, _ = run_pq_check(self, self.tmp, port)
            self.assertEqual(row, "127.0.0.1:%d,yes,,,,%s,,\n" % (port, first))


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class PqCheckLiveBreaksOnPq(unittest.TestCase):
    """A server behind a proxy that drops or resets first messages over about 1,200 bytes, as
    post-quantum offers are, but lets classical offers through (issue #13)."""

    BREAKS = "breaks when offered post-quantum key exchange"
    CLASSICAL_ONLY = "agreed only when no post-quantum group was offered"

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        try:
            cls.key, cls.cert = make_cert(cls.dir, ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        except BaseException:
            shutil.rmtree(cls.dir)
            raise

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def behind_proxy(self, mode, server_args=()):
        """Start s_server with SERVER_ARGS behind a proxy in MODE; return the proxy."""
        port = start_s_server(self, self.key, self.cert, list(server_args))
        proxy = SizeLimitProxy(port, mode)
        self.addCleanup(proxy.close)
        return proxy

    def check(self, mode, server_args, accepted, pq_detail):
        proxy = self.behind_proxy(mode, server_args)
        row, csv = run_pq_check(self, self.tmp, proxy.port, secs="2")
        self.assertEqual(row, "127.0.0.1:%d,%s,X25519,%s,%s,%s,yes,\n"
                         % (proxy.port, "yes" if accepted else "no", pq_detail, self.CLASSICAL_ONLY,
                            accepted))
        got = [(f.category, f.algorithm, f.risk) for f in classify(pqcheck.parse(csv))
               if f.category != "key_exchange" or (f.attrs or {}).get("default")]
        self.assertEqual(got, [("compatibility", "breaks when offered post-quantum key exchange", "weak-now"),
                               ("key_exchange", "X25519", "ec256")])
        return proxy

    def test_proxy_that_drops_large_first_messages(self):
        start = time.monotonic()
        proxy = self.check("drop", [], "", self.BREAKS)
        # One time limit for X25519MLKEM768; then the classical offer, which works, so
        # X25519MLKEM768 once more, as one time out alone could be a lost packet.
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(len([n for n in proxy.sizes if n > SizeLimitProxy.LIMIT]), 2)

    def test_proxy_that_resets_large_first_messages(self):
        # Every post-quantum offer but MLKEM512's is too large. The server does not accept MLKEM512
        # by default, so it refuses that one with a TLS alert.
        self.check("reset", [], "", self.BREAKS)

    def test_proxy_that_resets_but_server_accepts_mlkem512_is_yes_and_still_breaks(self):
        # MLKEM512's offer is small enough to get through, and the server accepts it.
        self.check("reset", ["-groups", "X25519:MLKEM512"], "MLKEM512", "")

    def test_server_that_accepts_x25519mlkem768_without_a_proxy_is_yes(self):
        port = start_s_server(self, self.key, self.cert, [])
        row, _ = run_pq_check(self, self.tmp, port, secs="2")
        self.assertEqual(row, "127.0.0.1:%d,yes,X25519MLKEM768,,,X25519MLKEM768,,\n" % port)


if __name__ == "__main__":
    unittest.main()
