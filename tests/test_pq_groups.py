"""pq-check.sh tries every post-quantum group its OpenSSL can offer (issue #10).

"python3 -m pqcinv pq-groups" picks the post-quantum groups from "openssl list -tls-groups"
with the classifier's rule, and pq-check.sh's CSV says which group the server accepted.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from pqcinv import normalize
from pqcinv.cbom import to_cbom
from pqcinv.classify import classify
from pqcinv.merge import merge
from pqcinv.model import Finding
from pqcinv.parsers import pqcheck

from test_cbom import HAVE_JSONSCHEMA, validator as cbom_validator

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

OPENSSL_36_GROUPS = ("secp256r1:secp384r1:secp521r1:x25519:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:"
                     "brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:"
                     "MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024\n")


def pq_groups(stdin):
    r = subprocess.run([sys.executable, "-m", "pqcinv", "pq-groups"], input=stdin, capture_output=True,
                       text=True, timeout=30, cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT))
    return r


class PqGroups(unittest.TestCase):
    def test_x25519mlkem768_then_hybrids_then_pure_mlkem_strongest_first(self):
        r = pq_groups(OPENSSL_36_GROUPS)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
                                            "MLKEM1024", "MLKEM768", "MLKEM512"])

    def test_hybrids_keep_openssl_order_and_come_before_pure_mlkem(self):
        r = pq_groups("x25519:MLKEM512:SecP384r1MLKEM1024:MLKEM1024:secp256r1:SecP256r1MLKEM768\n")
        self.assertEqual(r.stdout.split(), ["SecP384r1MLKEM1024", "SecP256r1MLKEM768", "MLKEM1024", "MLKEM512"])

    def test_a_new_hybrid_is_a_hybrid(self):
        r = pq_groups("MLKEM768:SecP521r1MLKEM1024:X25519MLKEM768\n")
        self.assertEqual(r.stdout.split(), ["X25519MLKEM768", "SecP521r1MLKEM1024", "MLKEM768"])

    def test_prints_nothing_without_post_quantum_groups(self):
        r = pq_groups("x25519:secp256r1\n")
        self.assertEqual((r.returncode, r.stdout), (0, ""))


class ParsePqGroup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def parse(self, text):
        path = os.path.join(self.tmp, "pq-check.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return [(f.asset, f.algorithm, f.risk, f.detail) for f in classify(pqcheck.parse(path))
                if f.category == "key_exchange" and not (f.attrs or {}).get("default")]

    def test_yes_is_the_accepted_group_and_pq_ready(self):
        got = self.parse("target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group\n"
                         "a.test:443,yes,X25519,,,MLKEM768\n"
                         "b.test:443,yes,X25519,,,MLKEM1024\n"
                         "c.test:443,yes,X25519,,,MLKEM512\n"
                         "d.test:443,yes,X25519,,,SecP256r1MLKEM768\n"
                         "e.test:443,yes,X25519,,,SecP384r1MLKEM1024\n"
                         "f.test:443,no,X25519,refused every post-quantum group OpenSSL 3.6.3 could offer (6),,\n")
        self.assertEqual(got, [
            ("a.test", "ML-KEM-768", "pq-ready", "server accepted MLKEM768"),
            ("b.test", "ML-KEM-1024", "pq-ready", "server accepted MLKEM1024"),
            ("c.test", "ML-KEM-512", "pq-ready", "server accepted MLKEM512"),
            ("d.test", "SecP256r1MLKEM768", "pq-ready", "server accepted SecP256r1MLKEM768"),
            ("e.test", "SecP384r1MLKEM1024", "pq-ready", "server accepted SecP384r1MLKEM1024"),
        ])

    def test_yes_without_pq_group_is_x25519mlkem768(self):
        for text in ("target,pq_hybrid_accepted,default_group\na.test:443,yes,X25519\n",
                     "target,pq_hybrid_accepted,default_group,pq_detail,default_detail\na.test:443,yes,X25519,,\n",
                     "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group\n"
                     "a.test:443,yes,X25519,,,\n"):
            self.assertEqual(self.parse(text), [("a.test", "X25519MLKEM768", "pq-ready",
                                                 "server accepted X25519MLKEM768")])

    def test_a_post_quantum_group_not_yet_known_is_pq_ready_under_its_own_name(self):
        got = self.parse("target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group\n"
                         "a.test:443,yes,X25519,,,SecP521r1MLKEM1024\n")
        self.assertEqual(got, [("a.test", "SecP521r1MLKEM1024", "pq-ready", "server accepted SecP521r1MLKEM1024")])

    def test_an_unknown_classical_group_still_needs_review(self):
        self.assertEqual(normalize.tls_group("ffdhe1234567"), "unknown:ffdhe1234567")


class CbomForANewGroup(unittest.TestCase):
    """A post-quantum group pqcinv has no entry for still makes a valid CBOM, as a KEM."""

    def setUp(self):
        self.findings = merge(classify([Finding("a.test", "key_exchange", normalize.tls_group("SecP521r1MLKEM1024"),
                                                "openssl", 443, "tls", detail="server accepted SecP521r1MLKEM1024")]))

    def test_is_a_kem(self):
        props = {c["bom-ref"]: c for c in to_cbom(self.findings, "1.7")["components"]}
        alg = props["crypto/algorithm/SecP521r1MLKEM1024"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(alg["primitive"], "kem")

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator rfc3987")
    def test_valid_cyclonedx(self):
        for spec in ("1.6", "1.7"):
            errors = [f"{list(e.path)}: {e.message}"
                      for e in cbom_validator(spec).iter_errors(to_cbom(self.findings, spec))]
            self.assertEqual(errors, [], spec)


if __name__ == "__main__":
    unittest.main()
