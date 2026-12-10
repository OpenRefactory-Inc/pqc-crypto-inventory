"""The root CA behind each site, from a trust store (issue #27).

Servers almost never send their root, so the build completes each chain from a trust store (the
system's CA bundle by default, or --trust-store): the root that issued the top certificate the server
sent is recorded as a certificate of the endpoint, role root, marked as found in the trust store.
"""
import json
import os
import shutil
import tempfile
import unittest

from pqcinv.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
X509 = os.path.join(HERE, "fixtures", "x509")


def pem(name):
    with open(os.path.join(X509, name)) as f:
        return f.read()


def chain_row(md):
    """The site's row in the table of the chain behind each site."""
    table = md.split("#### The chain behind each site")[1].split("####")[0]
    return next(l for l in table.splitlines() if l.startswith("| www.example.com | 443 |"))


class Roots(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        chains = os.path.join(self.tmp, "results", "02-network", "chains")
        os.makedirs(chains)
        # The server sends its own certificate and the P-256 intermediate an RSA root issued.
        with open(os.path.join(chains, "www.example.com_443.pem"), "w") as f:
            f.write("# cert-chain target: www.example.com:443\n" + pem("p384.pem") + pem("p256-intermediate.pem"))
        self.store = os.path.join(self.tmp, "store.pem")

    def build(self, store_pems=None, flag=True):
        if store_pems is not None:
            with open(self.store, "w") as f:
                f.write("".join(pem(p) for p in store_pems))
        out = os.path.join(self.tmp, "inventory")
        args = ["build", os.path.join(self.tmp, "results"), "--out", out]
        if flag:
            args += ["--trust-store", self.store if store_pems is not None else "none"]
        self.assertEqual(main(args), 0)
        with open(os.path.join(out, "findings.jsonl")) as f:
            fs = [json.loads(line) for line in f]
        with open(os.path.join(out, "report.md")) as f:
            md = f.read()
        return [x for x in fs if x["attrs"].get("role") == "root"], md

    def test_the_root_that_issued_the_top_certificate_is_recorded_from_the_trust_store(self):
        roots, md = self.build(["ed25519.pem", "rsa2048-root.pem"])
        self.assertEqual(len(roots), 1, roots)
        r = roots[0]
        self.assertEqual((r["asset"], r["port"], r["category"], r["algorithm"], r["risk"]),
                         ("www.example.com", 443, "certificate", "RSA-2048", "quantum-vulnerable"))
        self.assertEqual(r["attrs"]["subject"], "C=US, O=Example Labs, CN=Example Root RSA")
        self.assertEqual(r["attrs"]["depth"], 2)
        self.assertEqual(r["attrs"]["trust_store"], self.store)
        row = chain_row(md)
        self.assertIn("C=US, O=Example Labs, CN=Example Root RSA (RSA-2048, expires", row)
        self.assertIn("from the trust store", row)

    def test_a_root_missing_from_the_trust_store_is_said(self):
        roots, md = self.build(["ed25519.pem"])
        self.assertEqual(roots, [])
        row = chain_row(md)
        self.assertIn("root not in the trust store (issuer: C=US, O=Example Labs, CN=Example Root RSA)", row)

    def test_trust_store_none_leaves_chains_as_sent(self):
        roots, md = self.build()
        self.assertEqual(roots, [])
        row = chain_row(md)
        self.assertNotIn("Example Root RSA (", row)
        self.assertNotIn("trust store", row)


if __name__ == "__main__":
    unittest.main()
