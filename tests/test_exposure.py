"""Whether anyone can see a finding, or only someone inside (issue #28).

Taken from how the finding was found, never guessed: public sources (DNS, OpenID Connect keys, SAML
metadata), a CDN's edge and its settings, and a name that resolves only to public addresses are
public; host, container and people's-key collectors, other cloud settings and private addresses are
internal; anything else, such as a public address no public name points to, is unknown.
"""
import csv
import json
import os
import shutil
import tempfile
import unittest

from pqcinv.cli import main
from pqcinv.exposure import of
from pqcinv.model import Finding

PQ_HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq,site_name\n"
NAMES = {"www.example.com": {"addresses": ["1.1.1.1"], "scanned_at": "1.1.1.1", "ports": {443}},
         "intra.example.com": {"addresses": ["10.0.0.9"], "scanned_at": "10.0.0.9", "ports": {443}}}


def f(asset, source, service="tls", port=443, **attrs):
    return Finding(asset, "key_exchange", "X25519", source, port, service, attrs=attrs)


class Rules(unittest.TestCase):
    def test_public_sources_are_public(self):
        for source, service in (("dns", "dns"), ("jwks", "sso"), ("saml", "saml")):
            self.assertEqual(of(f("example.com", source, service, None), NAMES), "public", source)

    def test_a_cdn_edge_and_edge_settings_are_public(self):
        self.assertEqual(of(f("shop.example.com", "testssl", cdn="Cloudflare"), NAMES), "public")
        self.assertEqual(of(f("shop.example.com", "cloudflare", "cloudflare"), NAMES), "public")
        self.assertEqual(of(f("cf.example.com", "aws", "cloudfront"), NAMES), "public")

    def test_a_name_resolving_only_to_public_addresses_is_public_and_so_is_its_address(self):
        self.assertEqual(of(f("www.example.com", "testssl"), NAMES), "public")
        self.assertEqual(of(f("1.1.1.1", "nmap"), NAMES), "public")

    def test_private_addresses_and_names_on_them_are_internal(self):
        self.assertEqual(of(f("10.0.0.5", "openssl"), NAMES), "internal")
        self.assertEqual(of(f("intra.example.com", "testssl"), NAMES), "internal")

    def test_host_and_cloud_findings_are_internal(self):
        self.assertEqual(of(f("db1", "host-crypto", "openssl", None), NAMES), "internal")
        self.assertEqual(of(f("kms:us-east-1:k", "aws", "kms", None), NAMES), "internal")
        self.assertEqual(of(f("laptop", "credentials", "ssh-client", None), NAMES), "internal")

    def test_a_public_address_no_public_name_points_to_is_unknown(self):
        self.assertEqual(of(f("9.9.9.9", "testssl"), NAMES), "unknown")
        self.assertEqual(of(f("Acme SSO", "vendor", "vendor", None), NAMES), "unknown")


class Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        res = os.path.join(cls.tmp, "results", "02-network")
        os.makedirs(res)
        no = ",no,X25519,refused every post-quantum group,,,,\n"
        with open(os.path.join(res, "pq-check.csv"), "w") as fh:
            fh.write(PQ_HEADER + "10.0.0.5:443" + no + "9.9.9.9:443" + no + "www.example.com:443" + no)
        with open(os.path.join(res, "hostname-addresses.csv"), "w") as fh:
            fh.write("name,address,scanned_ports\nwww.example.com,1.1.1.1,443\n")
        out = os.path.join(cls.tmp, "inventory")
        assert main(["build", os.path.dirname(res), "--out", out, "--trust-store", "none"]) == 0
        with open(os.path.join(out, "assets.csv")) as fh:
            cls.assets = {r["asset"]: r for r in csv.DictReader(fh)}
        with open(os.path.join(out, "inventory.csv")) as fh:
            cls.inventory = list(csv.DictReader(fh))
        with open(os.path.join(out, "report.md")) as fh:
            cls.md = fh.read()
        with open(os.path.join(out, "cbom.json")) as fh:
            cls.cbom = json.load(fh)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_assets_and_inventory_say_who_can_see_each(self):
        self.assertEqual({a: r["exposure"] for a, r in self.assets.items()},
                         {"10.0.0.5": "internal", "9.9.9.9": "unknown", "www.example.com": "public"})
        self.assertEqual({r["asset"]: r["exposure"] for r in self.inventory},
                         {"10.0.0.5": "internal", "9.9.9.9": "unknown", "www.example.com": "public"})

    def test_the_report_counts_public_endpoints_and_lists_them_first(self):
        self.assertIn("**1 of them is public**", self.md)
        table = self.md.split("## Endpoints without post-quantum key exchange")[1].split("\n## ")[0]
        rows = [l for l in table.splitlines() if l.startswith("| ") and not l.startswith(("| Asset", "| ---"))]
        self.assertTrue(rows[0].startswith("| www.example.com | 443 | tls | public |"), rows)

    def test_the_cbom_says_it_too(self):
        props = {s["name"]: {p["name"]: p["value"] for p in s.get("properties", [])} for s in self.cbom["services"]}
        self.assertEqual(props["www.example.com:443"]["pqcinv:exposure"], "public")
        self.assertEqual(props["10.0.0.5:443"]["pqcinv:exposure"], "internal")


if __name__ == "__main__":
    unittest.main()
