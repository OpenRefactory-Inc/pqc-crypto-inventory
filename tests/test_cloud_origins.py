"""Step 2 scans the origins step 6 found on its last run (issue #26).

The CloudFront and Cloudflare files in results/06-cloud name each site's origin. Step 2 adds them to
the origins in CDN_ORIGINS, under the same rule (inside SCAN_RANGES, checked with the site's name), and
a site listed in CDN_ORIGINS keeps what is listed there.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from pqcinv.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASH = shutil.which("bash") or "/bin/bash"


def cloudflare(ssl="strict", records=()):
    return {"pqcinv": "cloudflare", "zone": "example.com",
            "settings": {"ssl": ssl, "always_use_https": "on", "min_tls_version": "1.2", "tls_1_3": "on"},
            "authenticated_origin_pulls": False, "certificate_packs": [],
            "records": [{"type": t, "name": n, "content": c, "proxied": True} for t, n, c in records]}


CLOUDFRONT = {"pqcinv": "aws-cloudfront", "region": "global", "distributions": [
    {"Id": "E1", "DomainName": "d1.cloudfront.net", "Aliases": ["cf.example.com"], "ViewerProtocolPolicies": ["https-only"],
     "Origins": [{"DomainName": "10.0.0.7", "OriginProtocolPolicy": "https-only", "OriginSslProtocols": ["TLSv1.2"],
                  "HTTPSPort": 443},
                 {"DomainName": "bucket.s3.amazonaws.com", "S3": True}]}]}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def read(path):
    with open(path) as f:
        return f.read()


class Command(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.cloud = os.path.join(self.tmp, "06-cloud")
        write(os.path.join(self.cloud, "cloudflare-example.com.json"), json.dumps(cloudflare(records=[
            ("A", "www.example.com", "10.0.0.5"), ("A", "shop.example.com", "10.0.0.6"),
            ("CNAME", "app.example.com", "t1.cfargotunnel.com"), ("A", "far.example.com", "198.51.100.9")])))
        write(os.path.join(self.cloud, "aws-cloudfront-default.json"), json.dumps(CLOUDFRONT))

    def path(self, name):
        return os.path.join(self.tmp, name)

    def run_hostnames(self, *extra):
        write(self.path("found"), "10.0.0.5:443\n10.0.0.6:443\n10.0.0.7:443\n10.0.0.9:443\n")
        args = ["hostnames", "--ranges", "10.0.0.0/24", "--found", self.path("found"), "--targets", self.path("targets"),
                "--cloud", self.cloud, "--origins-out", self.path("cdn-origins.csv")] + list(extra)
        self.assertEqual(main(args), 0)
        return read(self.path("targets")).splitlines(), read(self.path("cdn-origins.csv")).splitlines()

    def test_origins_from_step_6_inside_scan_ranges_are_scanned_with_the_site_name(self):
        targets, rows = self.run_hostnames()
        self.assertEqual(sorted(targets), ["10.0.0.5:443 10.0.0.5 www.example.com", "10.0.0.6:443 10.0.0.6 shop.example.com",
                                           "10.0.0.7:443 10.0.0.7 cf.example.com"])
        self.assertIn("far.example.com,198.51.100.9,443,no,outside SCAN_RANGES", rows)

    def test_a_site_in_cdn_origins_keeps_what_is_listed_there(self):
        write(self.path("origins.txt"), "shop.example.com 10.0.0.9:443\n")
        targets, rows = self.run_hostnames("--origins", self.path("origins.txt"))
        self.assertIn("10.0.0.9:443 10.0.0.9 shop.example.com", targets)
        self.assertNotIn("10.0.0.6:443 10.0.0.6 shop.example.com", targets)
        self.assertEqual(sum(r.startswith("shop.example.com,") for r in rows), 1)

    def test_origins_without_a_tls_connection_to_check_are_left_out(self):
        write(os.path.join(self.cloud, "cloudflare-example.com.json"),
              json.dumps(cloudflare(ssl="flexible", records=[("A", "www.example.com", "10.0.0.5")])))
        targets, rows = self.run_hostnames()
        self.assertEqual(targets, ["10.0.0.7:443 10.0.0.7 cf.example.com"])   # not HTTP only, S3 or a Tunnel
        self.assertFalse([r for r in rows if r.startswith(("www.", "app.", "cf.example.com,bucket"))])


class ScanNetwork(unittest.TestCase):
    def test_step_2_reads_the_origins_of_step_6s_last_run(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        net = os.path.join(tmp, "collectors", "02-network")
        os.makedirs(net)
        shutil.copy(os.path.join(ROOT, "collectors", "common.sh"), os.path.join(tmp, "collectors"))
        shutil.copy(os.path.join(ROOT, "collectors", "02-network", "scan-network.sh"), net)
        bin_, checked = os.path.join(tmp, "bin"), os.path.join(tmp, "checked.txt")
        xml = ('<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.2" addrtype="ipv4"/><ports>'
               '<port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/>'
               '</port></ports></host></nmaprun>')
        for path, body in {os.path.join(bin_, "nmap"): '#!/bin/sh\nwhile [ "$1" != -oX ]; do shift; done\n'
                                                       "printf '%%s\\n' '%s' > \"$2\"\n" % xml,
                           os.path.join(net, "pq-check.sh"): '#!/bin/sh\necho target\ncat "$1" > "%s"\n' % checked,
                           os.path.join(net, "cert-chain.sh"): "#!/bin/sh\n"}.items():
            write(path, body)
            os.chmod(path, 0o755)
        results = os.path.join(tmp, "results")
        write(os.path.join(results, "06-cloud", "cloudflare-example.com.json"),
              json.dumps(cloudflare(records=[("A", "www.example.com", "127.0.0.2")])))
        config = os.path.join(tmp, "config.env")
        write(config, 'SCAN_I_HAVE_PERMISSION=yes\nRESULTS_DIR="%s"\nSCAN_RANGES=127.0.0.2\nSCAN_PORTS=443\n'
                      'TESTSSL=no-such-testssl\nSCAN_HOSTNAMES=no\n' % results)
        env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": tmp, "PQCINV_CONFIG": config, "PYTHONPATH": ROOT}
        r = subprocess.run([BASH, os.path.join(net, "scan-network.sh")], env=env, capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(read(checked), "127.0.0.2:443\n127.0.0.2:443 127.0.0.2 www.example.com\n")
        self.assertIn("www.example.com,127.0.0.2,443,yes,", read(os.path.join(results, "02-network", "cdn-origins.csv")))
        self.assertIn("step 6", r.stderr)


if __name__ == "__main__":
    unittest.main()
