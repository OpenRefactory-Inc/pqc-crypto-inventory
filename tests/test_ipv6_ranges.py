"""IPv6 addresses and blocks in SCAN_RANGES are scanned (issue #38).

nmap skips IPv6 targets unless it runs with -6, so scan-network.sh runs it once for the IPv4
ranges and once, with -6, for the IPv6 ones, and takes TLS and SSH targets from both. The IPv4
run passes nmap no extra options, which must work in the bash that ships with macOS, 3.2 (issue #44).
"""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASH = shutil.which("bash") or "/bin/bash"

# Records its arguments, and reports TLS on port 443 of the first target it was given.
FAKE_NMAP = r'''#!/bin/sh
echo "$*" >> "$NMAP_CALLS"
while [ "$1" != -oX ]; do shift; done
xml="$2"; shift 2
cat > "$xml" <<XML
<?xml version="1.0"?>
<nmaprun><host><address addr="$1"/><ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https" tunnel="ssl"/></port></ports></host></nmaprun>
XML
'''


class Ipv6Ranges(unittest.TestCase):
    def run_step_2(self, ranges, bash=BASH):
        """Run scan-network.sh with a fake nmap; return the nmap calls and the TLS targets found."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        net = os.path.join(tmp, "collectors", "02-network")
        os.makedirs(net)
        shutil.copy(os.path.join(ROOT, "collectors", "common.sh"), os.path.join(tmp, "collectors"))
        shutil.copy(os.path.join(ROOT, "collectors", "02-network", "scan-network.sh"), net)
        for name in ("pq-check.sh", "cert-chain.sh"):
            with open(os.path.join(net, name), "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(os.path.join(net, name), 0o755)
        bin_ = os.path.join(tmp, "bin")
        os.mkdir(bin_)
        with open(os.path.join(bin_, "nmap"), "w") as f:
            f.write(FAKE_NMAP)
        os.chmod(os.path.join(bin_, "nmap"), 0o755)
        config = os.path.join(tmp, "config.env")
        with open(config, "w") as f:
            f.write('SCAN_I_HAVE_PERMISSION=yes\nRESULTS_DIR="%s/results"\nSCAN_PORTS=443\nTESTSSL=no-such-testssl\n'
                    'SCAN_HOSTNAMES=no\nSCAN_RANGES="%s"\n' % (tmp, ranges))
        calls = os.path.join(tmp, "calls")
        env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": tmp, "PQCINV_CONFIG": config, "PYTHONPATH": ROOT,
               "NMAP_CALLS": calls}
        r = subprocess.run([bash, os.path.join(net, "scan-network.sh")], env=env, capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(calls) as f:
            lines = f.read().splitlines()
        with open(os.path.join(tmp, "results", "02-network", "tls-targets.txt")) as f:
            targets = f.read().split()
        return lines, targets

    def test_ipv6_ranges_are_scanned_with_dash_6_and_their_services_become_targets(self):
        lines, targets = self.run_step_2("192.0.2.10 2001:db8::5 198.51.100.0/24 2001:db8:1::/64")
        self.assertEqual(len(lines), 2, lines)
        v4 = next(l for l in lines if " -6 " not in f" {l} ")
        v6 = next(l for l in lines if " -6 " in f" {l} ")
        self.assertTrue(v4.endswith(" 192.0.2.10 198.51.100.0/24"), v4)
        self.assertTrue(v6.endswith(" 2001:db8::5 2001:db8:1::/64"), v6)
        self.assertEqual(targets, ["192.0.2.10:443", "[2001:db8::5]:443"])

    @unittest.skipUnless(os.path.exists("/bin/bash"), "needs /bin/bash")
    def test_ipv4_ranges_only_scan_with_the_bash_that_ships_with_macos(self):
        # /bin/bash is bash 3.2 on macOS, where an empty list of nmap options stopped the script
        # ("six[@]: unbound variable") before nmap ran.
        lines, targets = self.run_step_2("192.0.2.10 198.51.100.0/24", bash="/bin/bash")
        self.assertEqual(len(lines), 1, lines)
        self.assertNotIn(" -6 ", f" {lines[0]} ")
        self.assertTrue(lines[0].endswith(" 192.0.2.10 198.51.100.0/24"), lines[0])
        self.assertEqual(targets, ["192.0.2.10:443"])


if __name__ == "__main__":
    unittest.main()
