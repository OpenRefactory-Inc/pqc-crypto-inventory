"""pq-check.sh sends a site name (SNI) only for name targets (issue #14).

Sending an IP address as the site name is forbidden by the protocol (RFC 6066) and some servers
reject it; for [2001:db8::1]:443 the brackets went along too. A fake openssl records the
arguments of every s_client call.
"""
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import unittest

from test_pq_check_live import HEADER, OPENSSL, make_cert, refused_all, start_s_server

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PQ_CHECK = os.path.join(ROOT, "collectors", "02-network", "pq-check.sh")
BASH = shutil.which("bash") or "/bin/bash"

# "openssl version" says 3.5.0 and "openssl list" fails, so only X25519MLKEM768 is offered. Every
# s_client call writes its arguments, one line, to FAKE_OPENSSL_CALLS. The port picks the server:
# 1 accepts every group; 2 is TLS 1.2 with a Diffie-Hellman key too small for OpenSSL 3 (read
# again at security level 0); 3 resets every offer but the classical one (breaks on post-quantum).
FAKE_OPENSSL = """#!%s
case "$1" in
  version) echo "OpenSSL 3.5.0 8 Apr 2025"; exit 0 ;;
  list|ciphers) exit 1 ;;
esac
echo "$*" >> "$FAKE_OPENSSL_CALLS"
offer=; connect=; cipher=
while [ $# -gt 0 ]; do
  case "$1" in
    -groups) offer="$2"; shift ;;
    -connect) connect="$2"; shift ;;
    -cipher) cipher="$2"; shift ;;
  esac
  shift
done
case "${connect##*:}" in
  1) echo "Negotiated TLS1.3 group: ${offer:-X25519MLKEM768}" ;;
  2)
    case "$cipher" in
      *@SECLEVEL=0*) echo "Peer Temp Key: DH, 1024 bits"; exit 0 ;;
    esac
    echo "error:0A00018A:SSL routines:tls_process_ske_dhe:dh key too small:x.c:1:" >&2
    echo "New, (NONE), Cipher is (NONE)"; exit 1 ;;
  3)
    [ "$offer" = X25519:P-256:P-384 ] && { echo "Negotiated TLS1.3 group: X25519"; exit 0; }
    echo "CONNECTED(00000003)"; echo "write:errno=104" >&2; exit 1 ;;
esac
""" % BASH


class SiteName(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.openssl = os.path.join(self.tmp, "openssl")
        with open(self.openssl, "w") as f:
            f.write(FAKE_OPENSSL)
        os.chmod(self.openssl, 0o755)
        self.calls = os.path.join(self.tmp, "calls.txt")

    def run_pq_check(self, *lines):
        """Run pq-check.sh on target LINES; return (its CSV rows, the argument lines of every s_client call)."""
        path = os.path.join(self.tmp, "targets.txt")
        with open(path, "w") as f:
            f.write("".join(t + "\n" for t in lines))
        env = dict(os.environ, OPENSSL=self.openssl, FAKE_OPENSSL_CALLS=self.calls, PQ_CHECK_TIMEOUT="5")
        r = subprocess.run([BASH, PQ_CHECK, path], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith(HEADER), r.stdout)
        with open(self.calls) as f:
            return r.stdout[len(HEADER):].splitlines(), f.read().splitlines()

    def s_client_calls(self, *targets):
        """Run pq-check.sh on TARGETS; return {target: [the argument lines of its s_client calls]}."""
        _, lines = self.run_pq_check(*targets)
        out = {}
        for t in targets:
            out[t] = [line for line in lines if ("-connect %s " % t) in line + " "]
        return out

    def test_a_name_pinned_to_an_address_connects_there_and_sends_the_name(self):
        rows, lines = self.run_pq_check("www.example.com:1 192.0.2.10", "dh.example.com:2 192.0.2.11",
                                        "lb.example.com:3 2001:db8::12")
        for target, connect, n in (("www.example.com:1", "192.0.2.10:1", 2),
                                   ("dh.example.com:2", "192.0.2.11:2", 3),
                                   ("lb.example.com:3", "[2001:db8::12]:3", 3)):
            calls = [line for line in lines if ("-connect %s " % connect) in line + " "]
            self.assertEqual(len(calls), n, lines)
            for line in calls:
                self.assertIn("-servername %s " % target.rsplit(":", 1)[0], line + " ")
        self.assertFalse([line for line in lines if "example.com:" in line], lines)
        # The CSV keeps name:port as the target.
        self.assertEqual([r.split(",")[0] for r in rows], ["www.example.com:1", "dh.example.com:2", "lb.example.com:3"])
        self.assertEqual(rows[2].split(",")[-2], "yes")   # port 3 breaks on post-quantum offers

    def test_an_address_in_brackets_is_accepted_too(self):
        _, lines = self.run_pq_check("v6.example.com:1 [2001:db8::13]")
        self.assertTrue(lines)
        for line in lines:
            self.assertIn("-connect [2001:db8::13]:1 -servername v6.example.com", line)

    def test_ip_targets_connect_without_a_site_name(self):
        targets = ["192.0.2.1:1", "192.0.2.2:2", "192.0.2.3:3", "[2001:db8::1]:1", "[2001:db8::2]:2",
                   "[2001:db8::3]:3"]
        calls = self.s_client_calls(*targets)
        for t in targets:
            # Port 1: post-quantum offer and default handshake; 2: also the security level 0 try;
            # 3: also the classical offer, after the default handshake.
            self.assertEqual(len(calls[t]), {"1": 2, "2": 3, "3": 3}[t.rsplit(":", 1)[1]], calls[t])
            for line in calls[t]:
                self.assertNotIn("-servername", line)

    def test_name_targets_send_the_name_in_every_handshake(self):
        targets = ["www.example.com:1", "dh.example.com:2", "lb.example.com:3"]
        calls = self.s_client_calls(*targets)
        for t in targets:
            self.assertTrue(calls[t])
            for line in calls[t]:
                self.assertIn("-servername %s " % t.rsplit(":", 1)[0], line + " ")


def server_name(hello):
    """The site name (SNI) in a TLS record holding a ClientHello, or None."""
    try:
        p = 5 + 4 + 2 + 32                       # record and handshake headers, version, random
        p += 1 + hello[p]                        # session id
        p += 2 + struct.unpack("!H", hello[p:p + 2])[0]   # cipher suites
        p += 1 + hello[p]                        # compression methods
        end = p + 2 + struct.unpack("!H", hello[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            kind, size = struct.unpack("!HH", hello[p:p + 4])
            if kind == 0:                        # server_name: list length, type, name length, name
                n = struct.unpack("!H", hello[p + 7:p + 9])[0]
                return hello[p + 9:p + 9 + n].decode()
            p += 4 + size
    except (IndexError, struct.error):
        pass
    return None


class SniProxy:
    """Listens on HOST (127.0.0.1 or ::1) and sends each connection to the s_server on 127.0.0.1 for
    the site name its ClientHello carries, from ROUTES (name -> port; None for no site name). A
    connection for any other name is closed. NAMES lists the site name of every ClientHello."""

    def __init__(self, routes, host="127.0.0.1"):
        self.routes = routes
        self.sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
        self.sock.bind((host, 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.names, self.conns, self.lock = [], [], threading.Lock()
        self.stop = threading.Event()
        self.threads = [threading.Thread(target=self._serve, daemon=True)]
        self.threads[0].start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            with self.lock:
                self.conns.append(c)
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
            first = head + (self._read(c, struct.unpack("!H", head[3:5])[0]) if len(head) == 5 else b"")
            name = server_name(first)
            with self.lock:
                self.names.append(name)
            if name not in self.routes:
                c.close()
                return
            up = socket.create_connection(("127.0.0.1", self.routes[name]), timeout=5)
            with self.lock:
                self.conns.append(up)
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


# Stands in for a hosts file: runs the real openssl, but connects to 127.0.0.1 for any name under
# .test, keeping the port. The site name is whatever pq-check.sh passed with -servername.
PIN_TO_LOOPBACK = """#!%s
args=()
while [ $# -gt 0 ]; do
  if [ "$1" = -connect ]; then
    case "$2" in *.test:*) args+=(-connect "127.0.0.1:${2##*:}"); shift 2; continue ;; esac
  fi
  args+=("$1"); shift
done
exec "%s" "${args[@]}"
"""


def have_ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class SiteNameLive(unittest.TestCase):
    """Two names on one address and port, told apart only by the site name: a proxy on 127.0.0.1
    sends pq.test to an s_server that accepts X25519MLKEM768 and classic.test (and connections
    with no site name) to one that offers only X25519. (One s_server with -servername and -cert2
    switches only the certificate; -groups applies to both names.)"""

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
        pq = start_s_server(self, self.key, self.cert, ["-groups", "X25519MLKEM768:X25519"])
        classic = start_s_server(self, self.key, self.cert, ["-groups", "X25519"])
        self.routes = {"pq.test": pq, "classic.test": classic, None: classic}
        self.openssl = os.path.join(self.tmp, "openssl")
        with open(self.openssl, "w") as f:
            f.write(PIN_TO_LOOPBACK % (BASH, OPENSSL))
        os.chmod(self.openssl, 0o755)

    def proxy(self, host="127.0.0.1"):
        p = SniProxy(self.routes, host)
        self.addCleanup(p.close)
        return p

    def run_pq_check(self, *targets):
        path = os.path.join(self.tmp, "targets.txt")
        with open(path, "w") as f:
            f.write("".join(t + "\n" for t in targets))
        env = dict(os.environ, OPENSSL=self.openssl, PQ_CHECK_TIMEOUT="10")
        r = subprocess.run([BASH, PQ_CHECK, path], env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith(HEADER), r.stdout)
        return r.stdout[len(HEADER):].splitlines()

    def test_each_name_gets_its_own_result(self):
        p = self.proxy()
        rows = self.run_pq_check("pq.test:%d" % p.port, "classic.test:%d" % p.port)
        self.assertEqual(rows, ["pq.test:%d,yes,X25519MLKEM768,,,X25519MLKEM768,," % p.port,
                                "classic.test:%d,no,X25519,%s,,,," % (p.port, refused_all())])
        self.assertEqual(set(p.names), {"pq.test", "classic.test"})

    def test_ipv4_target_sends_no_site_name(self):
        p = self.proxy()
        rows = self.run_pq_check("127.0.0.1:%d" % p.port)
        self.assertEqual(rows, ["127.0.0.1:%d,no,X25519,%s,,,," % (p.port, refused_all())])
        self.assertTrue(p.names)
        self.assertEqual(set(p.names), {None})

    def run_pinned(self, *lines):
        """pq-check.sh with the real openssl, no stand-in for a hosts file: pinned lines need none."""
        self.openssl = OPENSSL
        return self.run_pq_check(*lines)

    def test_names_pinned_to_an_address_each_get_their_own_result(self):
        p = self.proxy()
        rows = self.run_pinned("pq.test:%d 127.0.0.1" % p.port, "classic.test:%d 127.0.0.1" % p.port)
        self.assertEqual(rows, ["pq.test:%d,yes,X25519MLKEM768,,,X25519MLKEM768,," % p.port,
                                "classic.test:%d,no,X25519,%s,,,," % (p.port, refused_all())])
        self.assertEqual(set(p.names), {"pq.test", "classic.test"})

    def test_an_origin_checked_with_each_site_name_gets_each_site_result(self):
        # A CDN's origin (#24): the address, sending each site's name in turn, as the CDN does.
        p = self.proxy()
        rows = self.run_pinned("127.0.0.1:%d 127.0.0.1 pq.test" % p.port, "127.0.0.1:%d 127.0.0.1 classic.test" % p.port)
        self.assertEqual(rows, ["127.0.0.1:%d,yes,X25519MLKEM768,,,X25519MLKEM768,,pq.test" % p.port,
                                "127.0.0.1:%d,no,X25519,%s,,,,classic.test" % (p.port, refused_all())])
        self.assertEqual(set(p.names), {"pq.test", "classic.test"})

    @unittest.skipUnless(have_ipv6_loopback(), "needs IPv6 on ::1")
    def test_a_name_pinned_to_an_ipv6_address(self):
        p = self.proxy("::1")
        rows = self.run_pinned("pq.test:%d ::1" % p.port)
        self.assertEqual(rows, ["pq.test:%d,yes,X25519MLKEM768,,,X25519MLKEM768,," % p.port])
        self.assertEqual(set(p.names), {"pq.test"})

    @unittest.skipUnless(have_ipv6_loopback(), "needs IPv6 on ::1")
    def test_ipv6_target_sends_no_site_name(self):
        p = self.proxy("::1")
        rows = self.run_pq_check("[::1]:%d" % p.port)
        self.assertEqual(rows, ["[::1]:%d,no,X25519,%s,,,," % (p.port, refused_all())])
        self.assertTrue(p.names)
        self.assertEqual(set(p.names), {None})


if __name__ == "__main__":
    unittest.main()
