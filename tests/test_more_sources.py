"""DNS, SAML, UDP (IKE, QUIC), VPN settings and the extra AWS reads."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pqcinv.cbom import to_cbom
from pqcinv.classify import classify
from pqcinv.parsers import dns, host, saml, udp, aws

HERE = os.path.dirname(__file__)
REAL = os.path.join(HERE, "fixtures", "real")
SYN = os.path.join(HERE, "fixtures", "synthetic")


def got(mod, path):
    return [(f.asset, f.category, f.algorithm, f.risk) for f in classify(mod.parse(path))]


class TestDNS(unittest.TestCase):
    """Real dig output from a BIND server with signed zones (see the fixture names)."""

    def test_dnssec_p256(self):
        fs = classify(dns.parse(os.path.join(REAL, "dns-lab.example.json")))
        k = [f for f in fs if f.attrs.get("role") == "dnssec_key"]
        self.assertEqual(len(k), 1)
        self.assertEqual((k[0].algorithm, k[0].risk), ("ECDSA P-256", "ec256-sig"))
        # key tags computed here match the ones BIND printed when it made the keys
        self.assertEqual(k[0].attrs["key_id"], "ZSK 60744, KSK 12442")

    def test_dnssec_rsa_sizes_and_sha1(self):
        legacy = got(dns, os.path.join(REAL, "dns-legacy.example.json"))
        self.assertIn(("legacy.example", "signature", "RSA-1024", "weak-now"), legacy)
        self.assertIn(("legacy.example", "signature", "RSA-2048", "quantum-vulnerable"), legacy)
        old = got(dns, os.path.join(REAL, "dns-old.example.json"))
        self.assertEqual(old, [("old.example", "signature", "RSA with SHA-1", "weak-now")])

    def test_dkim(self):
        g = got(dns, os.path.join(REAL, "dns-lab.example.json"))
        self.assertIn(("google._domainkey.lab.example", "signature", "RSA-1024", "weak-now"), g)
        self.assertIn(("selector1._domainkey.lab.example", "signature", "RSA-2048", "quantum-vulnerable"), g)
        self.assertIn(("ed._domainkey.lab.example", "signature", "Ed25519", "ec256-sig"), g)
        # "p=" empty means revoked: not reported
        self.assertFalse([x for x in g if x[0].startswith("old._domainkey")])

    def test_https_record_ech_and_quic(self):
        g = got(dns, os.path.join(REAL, "dns-lab.example.json"))
        self.assertIn(("lab.example", "key_exchange", "X25519", "ec256"), g)
        self.assertIn(("lab.example", "protocol", "QUIC", "ok"), g)
        self.assertFalse([x for x in g if x[0] == "www.lab.example"])    # h2 only, no ECH


class TestSAML(unittest.TestCase):
    def test_signing_certs(self):
        g = got(saml, os.path.join(SYN, "saml-metadata-example.xml"))
        ent = "http://www.okta.example/exk1example"
        self.assertIn((ent, "certificate", "RSA-2048", "quantum-vulnerable"), g)
        self.assertIn((ent, "certificate", "ECDSA P-256", "ec256-sig"), g)
        self.assertIn((ent, "signature", "RSA with SHA-256", "quantum-vulnerable"), g)


class TestUDP(unittest.TestCase):
    def test_ike_groups_from_lab(self):
        """Real probe of a strongSwan server configured with ecp256, ecp384, modp2048 and modp1024."""
        g = got(udp, os.path.join(REAL, "ike-probe-lab.jsonl"))
        kex = sorted(x[2] for x in g if x[1] == "key_exchange")
        self.assertEqual(kex, ["DH-1024", "DH-2048", "P-256", "P-384"])
        self.assertIn(("vpn.lab.example", "key_exchange", "DH-1024", "weak-now"), g)
        self.assertIn(("vpn.lab.example", "protocol", "IKEv2", "ok"), g)

    def test_ikev1_and_quic(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as t:
            t.write('{"pqcinv": "ike", "target": "old-vpn", "port": 500, "version": "IKEv1", "result": "accepted"}\n')
            t.write('{"pqcinv": "quic", "target": "www.example.com", "port": 443, "alt_svc": "h3=\\":443\\""}\n')
        try:
            g = got(udp, t.name)
        finally:
            os.unlink(t.name)
        self.assertIn(("old-vpn", "protocol", "IKEv1", "weak-now"), g)
        self.assertIn(("www.example.com", "protocol", "QUIC", "ok"), g)

    def test_probe_packet_is_well_formed(self):
        sys.path.insert(0, os.path.join(HERE, "..", "collectors", "02-network"))
        import importlib
        probe = importlib.import_module("ike-probe")
        pkt = probe._packet(19)
        self.assertEqual(len(pkt), int.from_bytes(pkt[24:28], "big"))
        self.assertEqual((pkt[16], pkt[17], pkt[18]), (33, 0x20, 34))      # SA first, IKEv2, IKE_SA_INIT


class TestVPNSettings(unittest.TestCase):
    def test_wireguard_and_strongswan(self):
        g = got(host, os.path.join(REAL, "host-vpn-lab.jsonl"))
        self.assertIn(("vpn-gw.lab/wg:wg0", "key_exchange", "X25519", "ec256"), g)    # 1 of 2 peers has a PSK
        self.assertIn(("vpn-gw.lab", "key_exchange", "P-256", "ec256"), g)
        self.assertIn(("vpn-gw.lab", "key_exchange", "DH-1024", "weak-now"), g)

    def test_wireguard_psk_on_every_peer(self):
        r = {"type": "wireguard", "interface": "wg1", "peers": "3", "psk_peers": "3", "source": "live"}
        f = classify(host._wireguard("h", r, "x"))[0]
        self.assertEqual((f.algorithm, f.risk), ("X25519 + PSK", "review"))

    def test_strongswan_additional_ml_kem(self):
        r = {"line": "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768", "file": "f"}
        names = [f.algorithm for f in classify(host._ipsec_config("h", r, "x"))]
        self.assertEqual(names, ["X25519", "ML-KEM-768"])


class TestMoreAWS(unittest.TestCase):
    def test_extra_reads(self):
        g = []
        for name in ("aws-ec2-keys-us-east-1.json", "aws-apigw-us-east-1.json", "aws-rds-us-east-1.json",
                     "aws-pca-us-east-1.json", "aws-cloudfront-default.json"):
            g += got(aws, os.path.join(SYN, name))
        self.assertIn(("ec2-key:us-east-1:bastion", "signature", "Ed25519", "ec256-sig"), g)
        self.assertIn(("legacy-api.example.com", "policy", "TLS_1_0", "weak-now"), g)
        self.assertIn(("api.example.com", "policy", "TLS_1_2", "review"), g)
        self.assertIn(("www.example.com", "policy", "TLSv1.2_2021", "review"), g)
        self.assertIn(("d222222abcdef8.cloudfront.net", "policy", "TLSv1", "weak-now"), g)
        self.assertIn(("rds:us-east-1:analytics", "certificate", "ECDSA P-384", "quantum-vulnerable"), g)
        pca = "pca:us-east-1:11111111-2222-3333-4444-555555555555"
        self.assertIn((pca, "certificate", "ECDSA P-256", "ec256-sig"), g)


class TestCBOMForNewSources(unittest.TestCase):
    def test_keys_services_and_protocols(self):
        fs = classify(dns.parse(os.path.join(REAL, "dns-lab.example.json"))
                      + udp.parse(os.path.join(REAL, "ike-probe-lab.jsonl"))
                      + saml.parse(os.path.join(SYN, "saml-metadata-example.xml")))
        for spec, quic in (("1.6", "other"), ("1.7", "quic")):
            bom = to_cbom(fs, spec)
            comps = {c["bom-ref"]: c for c in bom["components"]}
            types = {c["cryptoProperties"]["protocolProperties"]["type"] for c in comps.values()
                     if c.get("cryptoProperties", {}).get("assetType") == "protocol"}
            self.assertEqual(types, {"ike", quic})
            keys = [c for c in comps.values() if c.get("cryptoProperties", {}).get("assetType")
                    == "related-crypto-material"]
            self.assertTrue(any("dnssec_key" in c["bom-ref"] for c in keys))
            self.assertTrue(any("dkim_key" in c["bom-ref"] for c in keys))
            svc = {s["bom-ref"].split("/")[1] for s in bom["services"]}
            self.assertTrue({"dns", "email", "ike", "saml", "quic"} <= svc)


if __name__ == "__main__":
    unittest.main()
