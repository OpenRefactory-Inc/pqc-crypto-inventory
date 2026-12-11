"""Origins in CDN_ORIGINS are checked sending the site's name, as the CDN does (issue #24).

A CDN connects to the origin with the visitor's site name, and a server hosting several sites picks its
certificate and settings by it. So each origin line becomes the target "origin:port address site", and
its results are kept apart from the origin's other sites and from its check without a site name.
"""
import csv
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from pqcinv import hostnames
from pqcinv.cli import main
from pqcinv.hostnames import parse_found, parse_ranges
from pqcinv.parsers import testssl
from test_sni import BASH, FAKE_OPENSSL

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NET = os.path.join(ROOT, "collectors", "02-network")
PQ_HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq,site_name\n"


def read(path):
    with open(path) as f:
        return f.read()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class Targets(unittest.TestCase):
    def test_each_origin_target_sends_its_site_name(self):
        nets, _ = parse_ranges("10.0.0.0/24 2001:db8:1::/64")
        found = parse_found(["10.0.0.5:443", "10.0.0.6:8443", "[2001:db8:1::5]:443"])
        got = hostnames.check_origins(["www.example.com origin.example.com:8443", "shop.example.com 10.0.0.5:443",
                                       "blog.example.com 10.0.0.5", "v6.example.com [2001:db8:1::5]:443"],
                                      nets, found, resolve=lambda n: {"origin.example.com": ["10.0.0.6"]}.get(n, []))
        self.assertEqual(got.targets, ["origin.example.com:8443 10.0.0.6 www.example.com",
                                       "10.0.0.5:443 10.0.0.5 shop.example.com",
                                       "10.0.0.5:443 10.0.0.5 blog.example.com",
                                       "[2001:db8:1::5]:443 2001:db8:1::5 v6.example.com"])


class Collectors(unittest.TestCase):
    """pq-check.sh and cert-chain.sh with a fake openssl that records each s_client call."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.calls = os.path.join(self.tmp, "calls.txt")
        self.targets = os.path.join(self.tmp, "targets.txt")
        write(self.targets, "10.0.0.5:1 10.0.0.5 shop.example.com\n10.0.0.5:1 10.0.0.5 blog.example.com\n")

    def env(self, openssl_body):
        openssl = os.path.join(self.tmp, "openssl")
        write(openssl, openssl_body)
        os.chmod(openssl, 0o755)
        return dict(os.environ, OPENSSL=openssl, FAKE_OPENSSL_CALLS=self.calls, PQ_CHECK_TIMEOUT="5")

    def test_pq_check_sends_the_site_name_and_records_it(self):
        r = subprocess.run([BASH, os.path.join(NET, "pq-check.sh"), self.targets], env=self.env(FAKE_OPENSSL),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = list(csv.DictReader(r.stdout.splitlines()))
        self.assertEqual([(x["target"], x["site_name"]) for x in rows],
                         [("10.0.0.5:1", "shop.example.com"), ("10.0.0.5:1", "blog.example.com")])
        for line in read(self.calls).splitlines():
            self.assertIn("-connect 10.0.0.5:1 -servername ", line)
        self.assertEqual({line.split("-servername ")[1].split()[0] for line in read(self.calls).splitlines()},
                         {"shop.example.com", "blog.example.com"})

    def test_cert_chain_sends_the_site_name_and_keeps_one_file_per_site(self):
        pem = read(os.path.join(HERE, "fixtures", "x509", "p384.pem"))
        fake = ('#!%s\n[ "$1" = version ] && { echo "OpenSSL 3.5.0 8 Apr 2025"; exit 0; }\n'
                'echo "$*" >> "$FAKE_OPENSSL_CALLS"\ncat <<"PEM"\n%sPEM\n' % (BASH, pem))
        out = os.path.join(self.tmp, "chains")
        r = subprocess.run([BASH, os.path.join(NET, "cert-chain.sh"), self.targets, out], env=self.env(fake),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        files = sorted(os.listdir(out))
        self.assertEqual(len(files), 2, files)
        heads = sorted(read(os.path.join(out, f)).splitlines()[2] for f in files)
        self.assertEqual(heads, ["# cert-chain site name: blog.example.com", "# cert-chain site name: shop.example.com"])
        for line in read(self.calls).splitlines():
            self.assertIn("-connect 10.0.0.5:1 -servername ", line)


class TestsslFile(unittest.TestCase):
    def test_a_file_checked_with_a_site_name_is_filed_under_the_origin(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "t.json")
        data = json.loads(read(os.path.join(HERE, "fixtures", "real", "testssl-lab-ec.json")))
        for e in data:     # as testssl.sh writes it when given shop.example.com and --ip=10.0.0.5
            if e.get("ip", "/") != "/":
                e["ip"] = "shop.example.com/10.0.0.5"
        write(path, json.dumps(data))
        self.assertEqual(main(["testssl-site", path, "--asset", "10.0.0.5", "--site", "shop.example.com"]), 0)
        fs = testssl.parse(path)
        self.assertTrue(fs)
        self.assertEqual({(f.asset, f.attrs.get("site_name")) for f in fs}, {("10.0.0.5", "shop.example.com")})


class ScanNetwork(unittest.TestCase):
    """scan-network.sh keeps one target per site on the same origin; testssl.sh checks the origin once,
    as its TLS settings don't depend on the site name, and a CDN's edge once per zone (the domain in
    DOMAINS a name falls under) and port, unless TESTSSL_EACH_SITE=yes (issues #49 and #51)."""

    def scan(self, extra="", edges=""):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        net = os.path.join(tmp, "collectors", "02-network")
        os.makedirs(net)
        shutil.copy(os.path.join(ROOT, "collectors", "common.sh"), os.path.join(tmp, "collectors"))
        shutil.copy(os.path.join(NET, "scan-network.sh"), net)
        bin_ = os.path.join(tmp, "bin")
        checked, calls = os.path.join(tmp, "checked.txt"), os.path.join(tmp, "testssl.txt")
        xml = ('<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports>'
               '<port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/>'
               '</port></ports></host></nmaprun>')
        scripts = {os.path.join(bin_, "nmap"): '#!/bin/sh\nwhile [ "$1" != -oX ]; do shift; done\n'
                                               "printf '%%s\\n' '%s' > \"$2\"\n" % xml,
                   os.path.join(net, "pq-check.sh"): '#!/bin/sh\necho target\ncat "$1" > "%s"\n' % checked,
                   os.path.join(net, "cert-chain.sh"): "#!/bin/sh\n",
                   os.path.join(bin_, "fake-testssl"): '#!/bin/sh\necho "$*" >> "%s"\n' % calls}
        for path, body in scripts.items():
            write(path, body)
            os.chmod(path, 0o755)
        origins = os.path.join(tmp, "origins.txt")
        write(origins, "shop.example.com 127.0.0.1:443\nblog.example.com 127.0.0.1:443\n")
        extra_targets = os.path.join(tmp, "extra.txt")
        write(extra_targets, edges)
        results = os.path.join(tmp, "results")
        config = os.path.join(tmp, "config.env")
        write(config, 'SCAN_I_HAVE_PERMISSION=yes\nRESULTS_DIR="%s"\nSCAN_RANGES=127.0.0.1\nSCAN_PORTS=443\n'
                      'TESTSSL="%s"\nSCAN_HOSTNAMES=no\nCDN_ORIGINS="%s"\nEXTRA_TLS_TARGETS="%s"\n'
                      'DOMAINS="example.com"\n%s'
                      % (results, os.path.join(bin_, "fake-testssl"), origins, extra_targets, extra))
        env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": tmp, "PQCINV_CONFIG": config, "PYTHONPATH": ROOT}
        r = subprocess.run([BASH, os.path.join(net, "scan-network.sh")], env=env, capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return read(calls).splitlines(), read(checked)

    def test_testssl_checks_an_origin_once_whatever_its_site_names(self):
        calls, checked = self.scan()
        self.assertEqual(checked, "127.0.0.1:443\n127.0.0.1:443 127.0.0.1 blog.example.com\n"
                                  "127.0.0.1:443 127.0.0.1 shop.example.com\n")
        self.assertEqual(len(calls), 1, calls)
        self.assertTrue(calls[0].endswith(" 127.0.0.1:443"), calls)

    def test_testssl_each_site_checks_every_site_name(self):
        calls, _ = self.scan("TESTSSL_EACH_SITE=yes\n")
        shop = next(line for line in calls if "shop.example.com" in line)
        self.assertIn(" --ip=127.0.0.1 ", shop)
        self.assertTrue(shop.endswith(" shop.example.com:443"), shop)
        self.assertEqual(len({line.split("--jsonfile ")[1].split()[0] for line in calls}), 3)

    # Three names on Cloudflare's edge (pinned to its addresses): two in the zone example.com, one outside DOMAINS.
    EDGES = "a.example.com:443 104.16.1.1\nb.example.com:443 104.16.1.2\nc.example.net:443 104.16.1.3\n"

    def test_testssl_checks_a_cdn_edge_once_per_zone_and_port(self):
        calls, checked = self.scan(edges=self.EDGES)
        edge = sorted(line.split()[-1] for line in calls if "--ip=104.16." in line)
        self.assertEqual(edge, ["a.example.com:443", "c.example.net:443"])
        for name in ("a.example.com", "b.example.com", "c.example.net"):
            self.assertIn(name, checked)

    def test_testssl_each_site_checks_every_cdn_edge_name(self):
        calls, _ = self.scan("TESTSSL_EACH_SITE=yes\n", edges=self.EDGES)
        self.assertEqual(len([line for line in calls if "--ip=104.16." in line]), 3)


class Build(unittest.TestCase):
    """Two sites on one origin address, and the address checked without a site name, stay three rows."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        res = os.path.join(cls.tmp, "results", "02-network")
        write(os.path.join(res, "pq-check.csv"), PQ_HEADER
              + "10.0.0.5:443,yes,X25519MLKEM768,,,X25519MLKEM768,,\n"
              + "10.0.0.5:443,no,X25519,refused every post-quantum group,,,,shop.example.com\n"
              + "10.0.0.5:443,yes,X25519MLKEM768,,,X25519MLKEM768,,blog.example.com\n")
        write(os.path.join(res, "cdn.csv"), "name,cdn,matched_by,addresses\n"
              "shop.example.com,Cloudflare,address,104.16.1.1\nblog.example.com,Cloudflare,address,104.16.1.2\n")
        write(os.path.join(res, "cdn-origins.csv"), "site,origin,port,scanned,reason\n"
              "shop.example.com,10.0.0.5,443,yes,\nblog.example.com,10.0.0.5,443,yes,\n")
        cls.out = os.path.join(cls.tmp, "inventory")
        assert main(["build", os.path.dirname(res), "--out", cls.out]) == 0
        with open(os.path.join(cls.out, "assets.csv")) as f:
            cls.assets = list(csv.DictReader(f))
        cls.md = read(os.path.join(cls.out, "report.md"))
        cls.cbom = json.loads(read(os.path.join(cls.out, "cbom.json")))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_one_row_per_site_name_at_the_origin(self):
        rows = {r["site_name"]: r["pq_key_exchange"] for r in self.assets if r["asset"] == "10.0.0.5"}
        self.assertEqual(rows, {"": "yes", "shop.example.com": "no", "blog.example.com": "yes"})

    def test_each_site_is_lined_up_with_its_own_origin_result(self):
        sec = self.md.split("## Sites behind a CDN")[1].split("\n## ")[0]
        self.assertIn("| shop.example.com | Cloudflare | not scanned | 10.0.0.5:443 |  | no |", sec)
        self.assertIn("| blog.example.com | Cloudflare | not scanned | 10.0.0.5:443 |  | yes |", sec)

    def test_the_cbom_has_a_service_per_site_name(self):
        names = sorted(s["name"] for s in self.cbom.get("services", []))
        self.assertEqual(names, ["10.0.0.5:443", "10.0.0.5:443 (blog.example.com)", "10.0.0.5:443 (shop.example.com)"])


if __name__ == "__main__":
    unittest.main()
