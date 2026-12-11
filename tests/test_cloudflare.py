"""Cloudflare's settings, read with a read-only API token (issue #25).

Step 6 records each zone's proxied DNS records, which name the site and its origin, the zone's SSL mode
(how Cloudflare connects to the origin), its edge settings and its edge certificates. The build marks
each proxied name as a Cloudflare edge, lines it up with its origin, and rates the connection from
Cloudflare to the origin as CloudFront's is rated.
"""
import csv
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from pqcinv.classify import classify
from pqcinv.cli import main
from pqcinv.parsers import cloudflare, detect

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASH = shutil.which("bash") or "/bin/bash"
# The collector runs with a PATH of the stand-ins and /usr/bin:/bin, so the real jq, which Homebrew puts
# in /opt/homebrew/bin, is linked in with the stand-ins (issue #45).
JQ = shutil.which("jq")


def zone(ssl="strict", always_https="on", min_tls="1.2", tls13="on", aop=False, records=None, packs=None):
    return {"pqcinv": "cloudflare", "zone": "example.com",
            "settings": {"ssl": ssl, "always_use_https": always_https, "min_tls_version": min_tls, "tls_1_3": tls13},
            "authenticated_origin_pulls": aop,
            "records": records if records is not None else [
                {"type": "A", "name": "www.example.com", "content": "203.0.113.10", "proxied": True},
                {"type": "AAAA", "name": "www.example.com", "content": "2001:db8::10", "proxied": True},
                {"type": "CNAME", "name": "shop.example.com", "content": "origin.example.com", "proxied": True},
                {"type": "CNAME", "name": "app.example.com", "content": "6ff42ae2.cfargotunnel.com", "proxied": True},
                {"type": "A", "name": "mail.example.com", "content": "203.0.113.20", "proxied": False},
                {"type": "MX", "name": "example.com", "content": "mail.example.com", "proxied": False}],
            "certificate_packs": packs if packs is not None else [
                {"type": "universal", "status": "active", "certificate_authority": "google",
                 "certificates": [{"hosts": ["example.com", "*.example.com"], "issuer": "GoogleTrustServices",
                                   "signature": "ECDSAWithSHA256", "expires_on": "2027-03-01T00:00:00Z",
                                   "status": "active"}]}]}


def parse(doc):
    tmp = tempfile.mkdtemp()
    try:
        path = os.path.join(tmp, "cloudflare-example.com.json")
        with open(path, "w") as f:
            json.dump(doc, f)
        assert detect(path)[0] == "cloudflare", detect(path)
        return classify(cloudflare.parse(path))
    finally:
        shutil.rmtree(tmp)


def by(findings, category, asset=None):
    return [f for f in findings if f.category == category and (asset is None or f.asset == asset)]


class Parse(unittest.TestCase):
    def test_each_proxied_name_is_a_cloudflare_edge(self):
        fs = parse(zone())
        self.assertEqual(sorted({(f.asset, f.algorithm) for f in by(fs, "cdn")}),
                         [("app.example.com", "Cloudflare"), ("shop.example.com", "Cloudflare"),
                          ("www.example.com", "Cloudflare")])

    def test_each_proxied_record_names_the_origin(self):
        fs = parse(zone())
        got = sorted((f.asset, f.attrs["origin"], f.attrs["port"], f.attrs["reason"]) for f in by(fs, "origin"))
        self.assertEqual(got, [("app.example.com", "6ff42ae2.cfargotunnel.com", "",
                                "Cloudflare Tunnel: no address to scan"),
                               ("shop.example.com", "origin.example.com", 443, "found by step 6 after step 2 ran"),
                               ("www.example.com", "2001:db8::10", 443, "found by step 6 after step 2 ran"),
                               ("www.example.com", "203.0.113.10", 443, "found by step 6 after step 2 ran")])

    def to_origin(self, **kw):
        fs = [f for f in parse(zone(**kw)) if f.service == "cloudflare-origin" and f.asset.startswith("shop.")]
        self.assertEqual(len(fs), 1, fs)
        return fs[0].algorithm, fs[0].risk

    def test_flexible_sends_http_to_the_origin(self):
        self.assertEqual(self.to_origin(ssl="flexible"), ("HTTP only", "weak-now"))
        self.assertEqual(self.to_origin(ssl="off"), ("HTTP only", "weak-now"))

    def test_full_with_visitors_allowed_http_sends_http_to_the_origin(self):
        self.assertEqual(self.to_origin(ssl="full", always_https="off"), ("HTTP when visitors use HTTP", "weak-now"))
        self.assertEqual(self.to_origin(ssl="strict", always_https="off"), ("HTTP when visitors use HTTP", "weak-now"))

    def test_full_does_not_check_the_origin_certificate(self):
        self.assertEqual(self.to_origin(ssl="full"), ("HTTPS, origin certificate not checked", "review"))

    def test_strict_checks_the_origin_certificate(self):
        self.assertEqual(self.to_origin(ssl="strict"), ("HTTPS, origin certificate checked", "ok"))
        self.assertEqual(self.to_origin(ssl="origin_pull", always_https="off"),
                         ("HTTPS, origin certificate checked", "ok"))

    def test_an_unknown_ssl_mode_is_for_review(self):
        self.assertEqual(self.to_origin(ssl=None)[1], "review")

    def test_flexible_origins_are_reached_on_port_80(self):
        fs = parse(zone(ssl="flexible"))
        self.assertEqual({f.attrs["port"] for f in by(fs, "origin", "shop.example.com")}, {80})

    def test_authenticated_origin_pulls_is_said(self):
        [o] = by(parse(zone(aop=True)), "origin", "shop.example.com")
        self.assertIn("client certificate", o.attrs["to_origin"])

    def edge(self, **kw):
        [f] = [f for f in parse(zone(**kw)) if f.service == "cloudflare" and f.asset == "www.example.com"]
        return f.risk

    def test_edge_allowing_tls_1_0_is_weak(self):
        self.assertEqual(self.edge(min_tls="1.0"), "weak-now")

    def test_edge_without_tls_1_3_cannot_do_post_quantum_key_exchange(self):
        self.assertEqual(self.edge(tls13="off"), "quantum-vulnerable")

    def test_edge_with_tls_1_3_is_checked_by_step_2(self):
        self.assertEqual(self.edge(), "review")

    def test_edge_certificates_are_recorded_with_their_signature(self):
        [c] = by(parse(zone()), "signature")
        self.assertEqual((c.asset, c.algorithm, c.risk), ("example.com", "ECDSA with SHA-256", "quantum-vulnerable"))
        self.assertEqual(c.attrs["issuer"], "GoogleTrustServices")

    def test_parts_that_could_not_be_read_are_left_out(self):
        doc = zone()
        doc.update(settings=None, records=None, certificate_packs=None, authenticated_origin_pulls=None)
        self.assertEqual(parse(doc), [])


class Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        res = os.path.join(cls.tmp, "results", "06-cloud")
        os.makedirs(res)
        with open(os.path.join(res, "cloudflare-example.com.json"), "w") as f:
            json.dump(zone(ssl="flexible"), f)
        out = os.path.join(cls.tmp, "inventory")
        assert main(["build", os.path.dirname(res), "--out", out]) == 0
        with open(os.path.join(out, "report.md")) as f:
            cls.md = f.read()
        with open(os.path.join(out, "cbom.json")) as f:
            cls.cbom = f.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_sites_are_lined_up_with_their_origins_and_the_setting(self):
        sec = self.md.split("## Sites behind a CDN")[1].split("\n## ")[0]
        self.assertIn("| shop.example.com | Cloudflare | not scanned | origin.example.com:80 | HTTP only (SSL mode flexible) | "
                      "not scanned: HTTP only: no TLS connection to check |", sec)
        self.assertIn("| app.example.com | Cloudflare | not scanned | 6ff42ae2.cfargotunnel.com | Cloudflare Tunnel | "
                      "not scanned: Cloudflare Tunnel: no address to scan |", sec)

    def test_the_cdn_to_origin_setting_is_rated_and_kept_out_of_the_cbom(self):
        self.assertIn("Cloudflare connects to your server over plain HTTP", self.md)
        self.assertNotIn("cloudflare-origin", self.cbom)


FAKE_CURL = r"""#!%s
# Answers like the Cloudflare API, from the URL; records its arguments and the header file it read.
for a in "$@"; do case "$a" in @*) cat "${a#@}" >> "$CALLS.headers" ;; esac; done
echo "$*" >> "$CALLS"
url="${@: -1}"
case "$url" in
  */zones\?*page=1*) echo '{"success":true,"result":[{"id":"z1","name":"example.com"},{"id":"z2","name":"other.org"}],"result_info":{"page":1,"total_pages":1}}' ;;
  */zones/z1/dns_records*page=1*) echo '{"success":true,"result":[{"type":"A","name":"www.example.com","content":"203.0.113.10","proxied":true,"ttl":1}],"result_info":{"page":1,"total_pages":2}}' ;;
  */zones/z1/dns_records*page=2*) echo '{"success":true,"result":[{"type":"CNAME","name":"shop.example.com","content":"origin.example.com","proxied":true}],"result_info":{"page":2,"total_pages":2}}' ;;
  */zones/z1/settings/ssl) echo '{"success":true,"result":{"id":"ssl","value":"full"}}' ;;
  */zones/z1/settings/always_use_https) echo '{"success":true,"result":{"id":"always_use_https","value":"on"}}' ;;
  */zones/z1/settings/min_tls_version) echo '{"success":true,"result":{"id":"min_tls_version","value":"1.2"}}' ;;
  */zones/z1/settings/tls_1_3) echo '{"success":true,"result":{"id":"tls_1_3","value":"on"}}' ;;
  */zones/z1/origin_tls_client_auth/settings) echo '{"success":true,"result":{"enabled":true}}' ;;
  */zones/z1/ssl/certificate_packs*) echo '{"success":true,"result":[{"type":"universal","status":"active","certificate_authority":"google","certificates":[{"hosts":["example.com"],"issuer":"GoogleTrustServices","signature":"ECDSAWithSHA256","expires_on":"2027-03-01","status":"active"}]}],"result_info":{"page":1,"total_pages":1}}' ;;
  *) echo '{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}]}' ;;
esac
"""


@unittest.skipUnless(JQ, "needs jq")
class Collector(unittest.TestCase):
    """cloudflare-collect.sh with a fake curl."""

    def run_collect(self, zones=""):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        bin_ = os.path.join(tmp, "bin")
        os.mkdir(bin_)
        os.symlink(JQ, os.path.join(bin_, "jq"))
        with open(os.path.join(bin_, "curl"), "w") as f:
            f.write(FAKE_CURL % BASH)
        os.chmod(os.path.join(bin_, "curl"), 0o755)
        self.calls = os.path.join(tmp, "calls.txt")
        self.results = os.path.join(tmp, "results")
        config = os.path.join(tmp, "config.env")
        with open(config, "w") as f:
            f.write('RESULTS_DIR="%s"\nCLOUDFLARE_ZONES="%s"\n' % (self.results, zones))
        env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": tmp, "PQCINV_CONFIG": config, "CALLS": self.calls,
               "CLOUDFLARE_API_TOKEN": "secret-token-123"}
        r = subprocess.run([BASH, os.path.join(ROOT, "collectors", "06-cloud", "cloudflare-collect.sh")], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def out(self, name):
        with open(os.path.join(self.results, "06-cloud", name)) as f:
            return json.load(f)

    def test_writes_each_zone_with_records_settings_and_certificates(self):
        r = self.run_collect()
        d = self.out("cloudflare-example.com.json")
        self.assertEqual(d["pqcinv"], "cloudflare")
        self.assertEqual(d["zone"], "example.com")
        self.assertEqual(d["records"], [
            {"type": "A", "name": "www.example.com", "content": "203.0.113.10", "proxied": True},
            {"type": "CNAME", "name": "shop.example.com", "content": "origin.example.com", "proxied": True}])
        self.assertEqual(d["settings"], {"ssl": "full", "always_use_https": "on", "min_tls_version": "1.2",
                                         "tls_1_3": "on"})
        self.assertIs(d["authenticated_origin_pulls"], True)
        self.assertEqual(d["certificate_packs"][0]["certificates"][0]["signature"], "ECDSAWithSHA256")
        # other.org's API calls are refused: what can't be read is null, with a warning.
        o = self.out("cloudflare-other.org.json")
        self.assertIsNone(o["records"])
        self.assertIn("other.org", r.stderr)

    def test_the_token_is_never_on_the_command_line_or_in_the_output(self):
        self.run_collect()
        with open(self.calls) as f:
            self.assertNotIn("secret-token-123", f.read())
        with open(self.calls + ".headers") as f:
            self.assertIn("Authorization: Bearer secret-token-123", f.read())
        for name in os.listdir(os.path.join(self.results, "06-cloud")):
            with open(os.path.join(self.results, "06-cloud", name)) as f:
                self.assertNotIn("secret-token-123", f.read())

    def test_zones_can_be_limited_by_name(self):
        self.run_collect(zones="example.com")
        self.assertEqual(os.listdir(os.path.join(self.results, "06-cloud")), ["cloudflare-example.com.json"])


if __name__ == "__main__":
    unittest.main()
