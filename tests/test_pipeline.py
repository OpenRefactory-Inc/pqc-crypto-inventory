"""Tests run against real tool output (tests/fixtures/real, captured from a lab of
openssl s_server, OpenSSH 9.6, nmap 7.94, testssl.sh 3.3dev, ssh-audit and Syft 1.18)
and hand-written samples (tests/fixtures/synthetic) for sources the lab could not produce.

Run with:  python3 -m unittest discover -s tests
"""
import json
import os
import tempfile
import unittest

from pqcinv import normalize as n
from pqcinv.classify import classify, classify_one
from pqcinv.merge import merge, rollup
from pqcinv.model import Finding
from pqcinv.parsers import detect, parse_dir
from pqcinv.cli import main

HERE = os.path.dirname(__file__)
REAL = os.path.join(HERE, "fixtures", "real")
SYN = os.path.join(HERE, "fixtures", "synthetic")


def build(path):
    raw, used, _ = parse_dir(path)
    return merge(classify(raw)), used


def find(findings, **kw):
    return [f for f in findings if all(getattr(f, k) == v for k, v in kw.items())]


class TestNormalize(unittest.TestCase):
    def test_p256_spellings(self):
        for s in ["secp256r1", "prime256v1", "P-256", "nistp256", "23"]:
            self.assertEqual(n.tls_group(s), "P-256", s)
        self.assertEqual(n.aws_key("ECC_NIST_P256"), "ECDSA P-256")
        self.assertEqual(n.aws_key("EC_prime256v1"), "ECDSA P-256")
        self.assertEqual(n.parse_key_text("EC 256 bits (curve P-256)"), "ECDSA P-256")

    def test_x25519_spellings(self):
        for s in ["x25519", "X25519", "ecdh_x25519", "29"]:
            self.assertEqual(n.tls_group(s), "X25519", s)
        self.assertEqual(n.ssh_kex("curve25519-sha256@libssh.org"), "X25519")

    def test_pq_groups(self):
        self.assertEqual(n.tls_group("X25519MLKEM768"), "X25519MLKEM768")
        self.assertEqual(n.tls_group("unknown-4588"), "X25519MLKEM768")
        self.assertEqual(n.ssh_kex("mlkem768x25519-sha256"), "mlkem768x25519 (hybrid PQ)")

    def test_signatures(self):
        self.assertEqual(n.sig_alg("sha1WithRSAEncryption"), "RSA with SHA-1")
        self.assertEqual(n.sig_alg("ECDSA with SHA256"), "ECDSA with SHA-256")
        self.assertEqual(n.ssh_hostkey("ssh-rsa"), "RSA with SHA-1")
        self.assertEqual(n.ssh_hostkey("rsa-sha2-512"), "RSA")
        self.assertEqual(n.ssh_hostkey("sk-ecdsa-sha2-nistp256@openssh.com"), "ECDSA P-256")


class TestClassify(unittest.TestCase):
    def risk(self, cat, alg):
        return classify_one(Finding("a", cat, alg, "t"))[0]

    def test_levels(self):
        self.assertEqual(self.risk("protocol", "TLS 1.0"), "weak-now")
        self.assertEqual(self.risk("key_exchange", "DH-1024"), "weak-now")
        self.assertEqual(self.risk("signature", "RSA with SHA-1"), "weak-now")
        self.assertEqual(self.risk("key_exchange", "X25519"), "ec256")
        self.assertEqual(self.risk("certificate", "ECDSA P-256"), "ec256-sig")
        self.assertEqual(self.risk("signature", "Ed25519"), "ec256-sig")
        self.assertEqual(self.risk("key_exchange", "P-384"), "quantum-vulnerable")
        self.assertEqual(self.risk("certificate", "RSA-2048"), "quantum-vulnerable")
        self.assertEqual(self.risk("key_exchange", "X25519MLKEM768"), "pq-ready")
        self.assertEqual(self.risk("key_exchange", "SecP256r1MLKEM768"), "pq-ready")
        self.assertEqual(self.risk("key", "AES-256"), "ok")

    def test_sha256_is_not_a_key_size(self):
        # Regression: "RSA with SHA-256" once read as a 256-bit RSA key.
        self.assertEqual(self.risk("signature", "RSA with SHA-256"), "quantum-vulnerable")

    def test_libraries(self):
        self.assertEqual(self.risk("library", "OpenSSL 1.1.1w"), "weak-now")
        self.assertEqual(self.risk("library", "OpenSSL 3.0.13"), "quantum-vulnerable")
        self.assertEqual(self.risk("library", "OpenSSL 3.5.1"), "pq-ready")
        self.assertEqual(self.risk("library", "Java 17.0.9"), "quantum-vulnerable")
        self.assertEqual(self.risk("library", "Java 25"), "pq-ready")
        # A process called "openssl" that loads libssl.so.3 is not "OpenSSL 3".
        self.assertEqual(self.risk("library", "openssl: process uses libssl.so.3"), "review")


class TestRealOutput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f, cls.used = build(REAL)

    def test_every_file_recognized(self):
        self.assertEqual(self.used, {"credentials": 1, "dns": 3, "host-crypto": 3, "nmap": 2, "pq-check": 1,
                                     "ssh-audit": 1, "syft": 1, "testssl": 4, "udp": 1})

    def test_nothing_unrecognized(self):
        self.assertEqual([f.algorithm for f in self.f if f.algorithm.startswith("unknown")], [])

    def test_p256_cert_found_by_two_tools(self):
        hits = find(self.f, port=8443, category="certificate", algorithm="ECDSA P-256")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].sources, ["nmap", "testssl"])
        self.assertEqual(hits[0].risk, "ec256-sig")

    def test_ssh_pq_hybrid_seen(self):
        self.assertTrue(find(self.f, port=2222, algorithm="sntrup761x25519 (hybrid PQ)"))

    def test_rollup(self):
        rows = {(r["asset"], str(r["port"])): r for r in rollup(self.f)}
        self.assertEqual(rows[("127.0.0.1", "2222")]["pq_key_exchange"], "yes")
        self.assertEqual(rows[("127.0.0.1", "8443")]["pq_key_exchange"], "no")
        self.assertIn("No TLS 1.3", rows[("127.0.0.1", "9443")]["notes"])

    def test_host_old_protocols_in_nginx(self):
        self.assertTrue(find(self.f, asset="vm", category="protocol", algorithm="TLS 1.0", risk="weak-now"))

    def test_pq_hybrid_server(self):
        # OpenSSL 3.5 s_server on 10443: testssl lists the KEM, pq-check confirms it.
        hit = find(self.f, port=10443, algorithm="X25519MLKEM768")
        self.assertEqual(hit[0].risk, "pq-ready")
        self.assertEqual(hit[0].sources, ["openssl", "testssl"])
        rows = {(r["asset"], str(r["port"])): r for r in rollup(self.f)}
        self.assertEqual(rows[("127.0.0.1", "10443")]["pq_key_exchange"], "yes")

    def test_mldsa_certificate(self):
        self.assertTrue(find(self.f, port=11443, category="certificate", algorithm="ML-DSA-65", risk="pq-ready"))
        self.assertTrue(find(self.f, port=11443, category="signature", algorithm="ML-DSA-65", risk="pq-ready"))

    def test_container_openssl(self):
        hits = find(self.f, service="container", algorithm="OpenSSL 3.0.13")
        self.assertEqual(len(hits), 1)


class TestBuiltInCrypto(unittest.TestCase):
    """Real output of host-crypto.sh on gh (Go 1.26.1), Syft (Go 1.23.4) and uv (Rust, rustls 0.23.41
    with aws-lc-rs): programs that carry their own crypto instead of loading the system's OpenSSL."""

    @classmethod
    def setUpClass(cls):
        cls.f, _ = build(REAL)
        cls.b = {x.algorithm: x for x in cls.f if x.service == "binary"}

    def test_found(self):
        self.assertEqual(set(self.b), {"Go 1.26.1", "Go 1.23.4", "rustls 0.23.41", "aws-lc-rs 1.16.2"})

    def test_rules(self):
        self.assertEqual(self.b["Go 1.26.1"].risk, "pq-ready")
        self.assertEqual(self.b["Go 1.23.4"].risk, "review")            # pre-standard Kyber draft only
        self.assertEqual(self.b["rustls 0.23.41"].risk, "pq-ready")
        self.assertIn("default features", self.b["rustls 0.23.41"].reason)
        self.assertEqual(self.b["aws-lc-rs 1.16.2"].risk, "pq-ready")

    def test_more_rules(self):
        risk = lambda a: classify_one(Finding("a", "library", a, "t"))[0]
        self.assertEqual(risk("ring 0.17.8"), "quantum-vulnerable")
        self.assertEqual(risk("rustls 0.23.20"), "quantum-vulnerable")
        self.assertEqual(risk("Go 1.22.5"), "quantum-vulnerable")
        self.assertEqual(risk("Go 1.24"), "pq-ready")

    def test_supported_but_not_default(self):
        rows = [Finding("h", "key_exchange", "X25519MLKEM768", "openssl", 443, "tls"),
                Finding("h", "key_exchange", "X25519", "openssl", 443, "tls", attrs={"default": True})]
        note = rollup(merge(classify(rows)))[0]["notes"]
        self.assertIn("default connection still uses X25519", note)


class TestCredentials(unittest.TestCase):
    """Real output of credentials-crypto.sh on a test account with Ed25519, ECDSA P-256 and P-384
    and RSA-3072 SSH keys, Ed25519/X25519 and RSA-4096 GPG keys, and SSH commit signing."""

    @classmethod
    def setUpClass(cls):
        cls.f, _ = build(REAL)
        cls.c = [x for x in cls.f if x.source == "credentials"]

    def test_same_key_in_agent_file_and_authorized_keys_is_one_finding(self):
        ed = [x for x in self.c if x.service == "ssh-user-key" and x.algorithm == "Ed25519"]
        self.assertEqual(len(ed), 1)
        self.assertEqual(ed[0].observed, "in_use")          # seen in the agent
        self.assertIn("may log in", ed[0].detail)           # and in authorized_keys

    def test_ssh_key_types(self):
        algs = {x.algorithm: x.risk for x in self.c if x.service == "ssh-user-key"}
        self.assertEqual(algs, {"Ed25519": "ec256-sig", "ECDSA P-256": "ec256-sig", "ECDSA P-384": "quantum-vulnerable",
                                "RSA-3072": "quantum-vulnerable"})

    def test_gpg_keys(self):
        algs = sorted(x.algorithm for x in self.c if x.service == "gpg")
        self.assertEqual(algs, ["Ed25519", "RSA-4096", "X25519"])

    def test_git_signing_and_ssh_client(self):
        self.assertTrue(find(self.c, service="git-signing", algorithm="Ed25519", risk="ec256-sig"))
        self.assertTrue(find(self.c, service="ssh-client", algorithm="sntrup761x25519 (hybrid PQ)"))
        self.assertTrue(find(self.c, service="ssh-client", category="library", algorithm="OpenSSH 9.6p1"))

    def test_no_private_data(self):
        with open(os.path.join(REAL, "credentials-lab.jsonl"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("PRIVATE KEY", text)
        self.assertNotIn("example.com", text)               # key comments (emails) are left out


class TestSyntheticOutput(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f, cls.used = build(SYN)

    def test_zeek_tsv_and_json(self):
        self.assertTrue(find(self.f, asset="10.0.3.22", algorithm="DH-1024", risk="weak-now"))
        self.assertTrue(find(self.f, asset="www.example.com", port=443, algorithm="X25519MLKEM768",
                             observed="in_use"))

    def test_aws(self):
        self.assertTrue(find(self.f, asset="api-alb", risk="pq-ready"))
        self.assertTrue(find(self.f, asset="old-alb", risk="weak-now"))
        self.assertFalse(find(self.f, asset="kms:us-east-1:3333-cccc"))   # pending deletion is skipped
        self.assertTrue(find(self.f, asset="kms:us-east-1:4444-dddd", algorithm="ML-DSA-65"))

    def test_jwks_rsa_size(self):
        self.assertTrue(find(self.f, asset="https://login.example.com", algorithm="RSA-2048"))

    def test_vendors(self):
        self.assertTrue(find(self.f, asset="PayrollNow", risk="review"))
        self.assertTrue(find(self.f, asset="VPNCo Gateway", category="vendor", risk="pq-ready"))

    def test_github_keys(self):
        from pqcinv.parsers.credentials import describe_openssh_key
        deploy = [x for x in self.f if x.service == "github" and x.attrs.get("role") == "deploy_key"]
        self.assertEqual([x.algorithm for x in deploy], ["RSA-3072"])       # size decoded from the key blob
        self.assertEqual(describe_openssh_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x")[0],
                         "Ed25519")

    def test_merge_across_sources(self):
        hit = find(self.f, asset="www.example.com", port=443, algorithm="X25519MLKEM768")
        self.assertEqual(hit[0].sources, ["openssl", "zeek"])


class TestCli(unittest.TestCase):
    def test_build_writes_outputs(self):
        with tempfile.TemporaryDirectory() as out:
            rc = main(["build", os.path.join(HERE, "fixtures"), "--out", out])
            self.assertEqual(rc, 0)
            for name in ["report.md", "inventory.csv", "assets.csv", "findings.jsonl", "cbom.json"]:
                self.assertTrue(os.path.getsize(os.path.join(out, name)) > 0, name)
            with open(os.path.join(out, "cbom.json"), encoding="utf-8") as f:
                cbom = json.load(f)
            self.assertEqual(cbom["specVersion"], "1.6")
            self.assertEqual({c["type"] for c in cbom["components"]}, {"cryptographic-asset", "library"})

    def test_unknown_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "notes.txt"), "w") as f:
                f.write("hello")
            self.assertIsNone(detect(os.path.join(d, "notes.txt")))


if __name__ == "__main__":
    unittest.main()
