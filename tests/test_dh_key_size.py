"""Diffie-Hellman keeps its key size from what OpenSSL reports (issue #8).

OpenSSL prints "Peer Temp Key: DH, 2048 bits"; pq-check.sh writes that as DH-2048, and the
parser accepts it as well as nmap's "dh 2048", so the rules can rate the size.
"""
import os
import shutil
import tempfile
import unittest

from pqcinv import normalize as n
from pqcinv.classify import classify
from pqcinv.parsers import pqcheck


class NormalizeDh(unittest.TestCase):
    def test_pq_check_form_keeps_the_size(self):
        self.assertEqual(n.tls_group("DH-2048"), "DH-2048")
        self.assertEqual(n.tls_group("DH-1024"), "DH-1024")

    def test_nmap_form_still_works(self):
        self.assertEqual(n.tls_group("dh 2048"), "DH-2048")


class ParseDh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_default_group_with_dh_size_is_rated_by_size(self):
        path = os.path.join(self.tmp, "pq-check.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write("target,pq_hybrid_accepted,default_group,pq_detail\n"
                    "a.test:443,no,DH-2048,server chose another key exchange\n"
                    "b.test:443,no,DH-1024,server refused\n")
        got = [(f.asset, f.category, f.algorithm, f.risk) for f in classify(pqcheck.parse(path))]
        self.assertEqual(got, [("a.test", "key_exchange", "DH-2048", "quantum-vulnerable"),
                               ("b.test", "key_exchange", "DH-1024", "weak-now")])

    def test_size_read_at_security_level_0_is_not_called_negotiated(self):
        path = os.path.join(self.tmp, "pq-check.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write("target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                    "a.test:443,no,DH-1024,server chose another key exchange,"
                    "client refused the key as too small; size read at security level 0\n"
                    "b.test:443,no,DH-2048,server chose another key exchange,\n")
        got = [(f.asset, f.algorithm, f.detail) for f in pqcheck.parse(path)]
        self.assertEqual(got, [
            ("a.test", "DH-1024", "a normal OpenSSL 3 client refuses this DH-1024 key as too small; "
                                  "size read at security level 0"),
            ("b.test", "DH-2048", "default handshake negotiated DH-2048")])


if __name__ == "__main__":
    unittest.main()
