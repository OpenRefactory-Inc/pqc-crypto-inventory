"""Fixes for false positives and noisy ratings found by reviewing the sample output."""
import os
import unittest

from pqcinv.classify import adjust_for_endpoints, classify, classify_one
from pqcinv.merge import merge, rollup
from pqcinv.model import Finding
from pqcinv.parsers import host, parse_dir

HERE = os.path.dirname(__file__)
REAL = os.path.join(HERE, "fixtures", "real")


def build(path):
    raw, used, _ = parse_dir(path)
    return adjust_for_endpoints(merge(classify(raw)))


class TestComments(unittest.TestCase):
    def test_comment_is_not_a_setting(self):
        """Ubuntu's default nginx.conf mentions SSLv3 in a comment. That is not SSLv3 being on."""
        r = {"type": "tls_config", "file": "/etc/nginx/nginx.conf",
             "line": "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE"}
        names = sorted(f.algorithm for f in host._tls_config("h", r, "x"))
        self.assertEqual(names, ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"])

    def test_ipsec_comment(self):
        r = {"line": "proposals = aes256-sha256-ecp384  # was modp1024 before 2024", "file": "f"}
        self.assertEqual([f.algorithm for f in host._ipsec_config("h", r, "x")], ["P-384"])


class TestFallbacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = build(os.path.join(HERE, "fixtures"))
        cls.assets = {(a["asset"], str(a["port"])): a for a in rollup(cls.f)}

    def test_pq_endpoint_not_rated_by_fallbacks(self):
        """OpenSSL 3.5 lab server: offers X25519MLKEM768 plus the usual classical groups."""
        a = self.assets[("127.0.0.1", "11443")]
        self.assertEqual(a["worst_risk"], "pq-ready")
        self.assertIn("Classical fallbacks", a["notes"])
        p256 = [f for f in self.f if (f.asset, f.port, f.algorithm) == ("127.0.0.1", 11443, "P-256")]
        self.assertEqual((p256[0].risk, p256[0].attrs.get("fallback")), ("ok", True))

    def test_classical_only_endpoint_still_flagged(self):
        x = [f for f in self.f if (f.asset, f.port, f.algorithm) == ("10.0.3.20", 22, "X25519")]
        self.assertEqual(x[0].risk, "ec256")

    def test_weak_fallback_keeps_its_rating(self):
        fs = [Finding("h", "key_exchange", "X25519MLKEM768", "t", 443, "tls"),
              Finding("h", "key_exchange", "DH-1024", "t", 443, "tls")]
        adjust_for_endpoints(classify(fs))
        self.assertEqual([f.risk for f in fs], ["pq-ready", "weak-now"])

    def test_seen_in_real_traffic_keeps_its_rating(self):
        fs = [Finding("h", "key_exchange", "X25519MLKEM768", "t", 443, "tls"),
              Finding("h", "key_exchange", "X25519", "zeek", 443, "tls", observed="in_use")]
        adjust_for_endpoints(classify(fs))
        self.assertEqual(fs[1].risk, "ec256")

    def test_classical_default_keeps_its_rating(self):
        fs = [Finding("h", "key_exchange", "X25519MLKEM768", "pq-check", 443, "tls"),
              Finding("h", "key_exchange", "X25519", "pq-check", 443, "tls", attrs={"default": True})]
        adjust_for_endpoints(classify(fs))
        self.assertEqual(fs[1].risk, "ec256")


class TestLibraries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = build(REAL)

    def lib(self, name):
        return [f for f in self.f if f.asset == "vm" and f.algorithm.startswith(name)]

    def test_loaded_library_says_by_whom(self):
        o = self.lib("OpenSSL 3.0")[0]
        self.assertEqual(o.observed, "in_use")
        self.assertIn("sshd", o.attrs["loaded_by"])
        self.assertEqual(o.risk, "quantum-vulnerable")

    def test_installed_but_unused(self):
        for name in ("GnuTLS", "NSS", "libgcrypt"):
            f = self.lib(name)[0]
            self.assertEqual((f.risk, f.attrs.get("loaded")), ("ok", False), name)

    def test_no_separate_process_rows_for_known_libraries(self):
        self.assertEqual([f.algorithm for f in self.f if "process uses" in f.algorithm], [])

    def test_unused_but_out_of_support_stays_weak(self):
        f = Finding("h", "library", "OpenSSL 1.1.1w", "host-crypto", attrs={"loaded": False})
        self.assertEqual(classify_one(f)[0], "weak-now")


class TestEc256Split(unittest.TestCase):
    def r(self, cat, alg, **attrs):
        return classify_one(Finding("h", cat, alg, "t", attrs=attrs))[0]

    def test_split(self):
        self.assertEqual(self.r("key_exchange", "P-256"), "ec256")
        self.assertEqual(self.r("signature", "ECDSA P-256"), "ec256-sig")
        self.assertEqual(self.r("certificate", "Ed25519"), "ec256-sig")
        self.assertEqual(self.r("key", "ECDSA P-256", key_usage="SIGN_VERIFY"), "ec256-sig")
        # encryption keys can be harvested like traffic
        self.assertEqual(self.r("key", "X25519", role="gpg_key"), "ec256")
        self.assertEqual(self.r("key", "ECDSA P-256", key_usage="KEY_AGREEMENT"), "ec256")


class TestNationalSecuritySystems(unittest.TestCase):
    def test_cnsa_notes_only_when_asked(self):
        f = Finding("h", "certificate", "RSA-2048", "t")
        self.assertNotIn("CNSA", classify_one(f)[1])
        self.assertIn("CNSA", classify_one(f, nss=True)[1])
        g = Finding("h", "key", "AES-128", "t")
        self.assertNotIn("national security", classify_one(g)[1].lower())


if __name__ == "__main__":
    unittest.main()
