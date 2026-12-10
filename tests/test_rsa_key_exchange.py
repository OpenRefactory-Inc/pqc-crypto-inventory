"""RSA key exchange is recorded with the server's key size (issue #11).

When a TLS 1.2 handshake agrees on a cipher whose key exchange is RSA, pq-check.sh writes
default_group as RSA-2048 (from "Server public key is 2048 bit"). The parser reads it, as it reads
nmap's "rsa 2048", as RSA key transport, which has no forward secrecy.
"""
import os
import shutil
import tempfile
import unittest

from pqcinv import normalize as n
from pqcinv.classify import classify
from pqcinv.parsers import pqcheck


class NormalizeRsa(unittest.TestCase):
    def test_pq_check_form_is_key_transport_with_its_size(self):
        self.assertEqual(n.tls_group("RSA-2048"), "RSA key transport (2048)")
        self.assertEqual(n.tls_group("RSA-1024"), "RSA key transport (1024)")

    def test_nmap_form_still_works(self):
        self.assertEqual(n.tls_group("rsa 2048"), "RSA key transport (2048)")


class ClassifyRsa(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_default_group_with_rsa_size_is_rated_by_size_and_forward_secrecy(self):
        path = os.path.join(self.tmp, "pq-check.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write("target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group\n"
                    "a.test:443,no,RSA-2048,server chose another key exchange,,\n"
                    "b.test:443,no,RSA-1024,server chose another key exchange,,\n")
        got = [(f.asset, f.category, f.algorithm, f.risk, f.reason) for f in classify(pqcheck.parse(path))]
        self.assertEqual(got, [
            ("a.test", "key_exchange", "RSA key transport (2048)", "quantum-vulnerable",
             "RSA key transport: no forward secrecy, not quantum-safe."),
            ("b.test", "key_exchange", "RSA key transport (1024)", "weak-now",
             "1024-bit key is too small today.")])


if __name__ == "__main__":
    unittest.main()
