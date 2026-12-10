"""OpenSSL's names for the curves under 256 bits are known and rated weak-now (issue #9).

pq-check.sh records elliptic curve key exchange by the name OpenSSL gives the curve, such as
secp224r1 or prime192v1, so those names must map to P-224 and P-192 for the rules to rate them.
"""
import os
import shutil
import tempfile
import unittest

from pqcinv import normalize as n
from pqcinv.classify import classify
from pqcinv.parsers import pqcheck


class NormalizeSmallCurves(unittest.TestCase):
    def test_openssl_names_for_p224(self):
        self.assertEqual(n.tls_group("secp224r1"), "P-224")

    def test_openssl_names_for_p192(self):
        self.assertEqual(n.tls_group("prime192v1"), "P-192")
        self.assertEqual(n.tls_group("secp192r1"), "P-192")


class ClassifySmallCurves(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_default_group_on_a_small_curve_is_weak_now(self):
        path = os.path.join(self.tmp, "pq-check.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write("target,pq_hybrid_accepted,default_group,pq_detail,default_detail\n"
                    "a.test:443,no,secp224r1,server chose another key exchange,\n"
                    "b.test:443,no,prime192v1,server chose another key exchange,\n")
        got = [(f.asset, f.category, f.algorithm, f.risk) for f in classify(pqcheck.parse(path))
               if (f.attrs or {}).get("default")]
        self.assertEqual(got, [("a.test", "key_exchange", "P-224", "weak-now"),
                               ("b.test", "key_exchange", "P-192", "weak-now")])


if __name__ == "__main__":
    unittest.main()
