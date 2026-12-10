"""The X.509 reader (issue #18): what a certificate's PEM says about its key, signature, names and dates,
read with the standard library only. The fixtures in tests/fixtures/x509 were made with OpenSSL 3.6; the
expected values below are what "openssl x509 -text -fingerprint -sha256" printed for them.
"""
import os
import unittest

from pqcinv import x509

HERE = os.path.dirname(os.path.abspath(__file__))
X509 = os.path.join(HERE, "fixtures", "x509")


def read(name):
    with open(os.path.join(X509, name), encoding="ascii") as f:
        certs = x509.read_pem(f.read())
    assert len(certs) == 1, name
    return x509.describe(certs[0])


UTC, GENERALIZED = 0x17, 0x18


def _elements(buf):
    """[(tag, value)] of the DER elements one after another in BUF."""
    out, i = [], 0
    while i < len(buf):
        tag, ln = buf[i], buf[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln, i = int.from_bytes(buf[i:i + n], "big"), i + n
        out.append((tag, buf[i:i + ln]))
        i += ln
    return out


def _encode(tag, value):
    n = len(value)
    size = bytes([n]) if n < 0x80 else bytes([0x80 | (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + size + value


def _with_tbs_field(der, offset_from_validity, value):
    """The certificate DER with one field of its TBSCertificate (found from the validity: 0 is the
    validity, 1 the subject) replaced by a SEQUENCE of VALUE, lengths re-encoded."""
    [(_, cert)] = _elements(der)
    (_, tbs), *rest = _elements(cert)
    fields = _elements(tbs)
    v = next(i for i, (tag, val) in enumerate(fields) if tag == 0x30 and val[:1] in (b"\x17", b"\x18"))
    fields[v + offset_from_validity] = (0x30, value)
    tbs = b"".join(_encode(t, val) for t, val in fields)
    return _encode(0x30, _encode(0x30, tbs) + b"".join(_encode(t, val) for t, val in rest))


def with_times(der, not_before, not_after):
    """The certificate DER with its validity dates replaced by (tag, text): dates as some CAs write
    them, which OpenSSL won't make."""
    return _with_tbs_field(der, 0, b"".join(_encode(t, s.encode()) for t, s in (not_before, not_after)))


_OID = {"CN": b"\x55\x04\x03", "O": b"\x55\x04\x0a", "OU": b"\x55\x04\x0b", "C": b"\x55\x04\x06"}


def with_subject(der, *rdns):
    """The certificate DER with its subject replaced: each RDN a list of (attribute, string tag, bytes)."""
    name = b"".join(_encode(0x31, b"".join(_encode(0x30, _encode(0x06, _OID[a]) + _encode(t, raw))
                                           for a, t, raw in rdn)) for rdn in rdns)
    return _with_tbs_field(der, 1, name)


class X509Reader(unittest.TestCase):
    def test_rsa_root(self):
        c = read("rsa2048-root.pem")
        self.assertEqual(c["key"], "RSA-2048")
        self.assertEqual(c["key_bits"], 2048)
        self.assertEqual(c["signature"], "RSA with SHA-256")
        self.assertEqual(c["subject"], "C=US, O=Example Labs, CN=Example Root RSA")
        self.assertEqual(c["subject_cn"], "Example Root RSA")
        self.assertEqual(c["issuer"], "C=US, O=Example Labs, CN=Example Root RSA")
        self.assertTrue(c["self_issued"])
        self.assertEqual(c["not_before"], "2026-12-09T10:33:53Z")
        self.assertEqual(c["not_after"], "2126-11-15T10:33:53Z")   # GeneralizedTime, after 2049
        self.assertEqual(c["fingerprint_sha256"],
                         "890EA238528115C81553DAD832C381F97482DB53B7CD06A20C36539379B37697")

    def test_p256_intermediate_signed_by_rsa(self):
        c = read("p256-intermediate.pem")
        self.assertEqual(c["key"], "ECDSA P-256")
        self.assertEqual(c["key_bits"], 256)
        self.assertEqual(c["signature"], "RSA with SHA-256")
        self.assertEqual(c["subject"], "O=Example Labs, CN=Example Int P-256")
        self.assertEqual(c["issuer"], "C=US, O=Example Labs, CN=Example Root RSA")
        self.assertEqual(c["issuer_cn"], "Example Root RSA")
        self.assertFalse(c["self_issued"])
        self.assertEqual(c["fingerprint_sha256"],
                         "296A1418A209D7AEFF7DA0522D6ED5D1CECBA5F6894CB7A388012BA3ED67072F")

    def test_p384(self):
        c = read("p384.pem")
        self.assertEqual(c["key"], "ECDSA P-384")
        self.assertEqual(c["key_bits"], 384)
        self.assertEqual(c["signature"], "ECDSA with SHA-384")
        self.assertEqual(c["subject"], "CN=p384.example")

    def test_ed25519(self):
        c = read("ed25519.pem")
        self.assertEqual(c["key"], "Ed25519")
        self.assertEqual(c["signature"], "Ed25519")
        self.assertTrue(c["self_issued"])

    def test_ml_dsa(self):
        c = read("mldsa65.pem")
        self.assertEqual(c["key"], "ML-DSA-65")
        self.assertEqual(c["signature"], "ML-DSA-65")

    def test_rsa_pss_key_is_rsa_of_its_size(self):
        # openssl req -x509 -newkey rsa-pss -pkeyopt rsa_keygen_bits:2048: key and signature are rsassaPss.
        c = read("rsa-pss2048.pem")
        self.assertEqual((c["key"], c["key_bits"], c["key_type"]), ("RSA-2048", 2048, "RSA-PSS"))
        self.assertEqual(c["signature"], "RSA-PSS")
        self.assertEqual(read("rsa2048-root.pem")["key_type"], "RSA")

    def test_dates_without_seconds_or_with_fractions(self):
        # RFC 5280 asks for seconds and no fractions, but older CAs wrote UTCTime without seconds, and
        # GeneralizedTime may carry fractional seconds.
        with open(os.path.join(X509, "p384.pem"), encoding="ascii") as f:
            [der] = x509.read_pem(f.read())
        for nb, na, want in [
            ((UTC, "2612091033Z"), (GENERALIZED, "21261115103353Z"), ("2026-12-09T10:33:00Z", "2126-11-15T10:33:53Z")),
            ((GENERALIZED, "20261209103353.25Z"), (GENERALIZED, "202612101033Z"),
             ("2026-12-09T10:33:53Z", "2026-12-10T10:33:00Z")),
            ((UTC, "261209103353Z"), (GENERALIZED, "20261210103353.5Z"), ("2026-12-09T10:33:53Z", "2026-12-10T10:33:53Z")),
        ]:
            with self.subTest(nb=nb, na=na):
                c = x509.describe(with_times(der, nb, na))
                self.assertEqual((c["not_before"], c["not_after"]), want)
                self.assertEqual(c["key"], "ECDSA P-384")

    def test_name_string_types_and_multi_valued_rdn(self):
        with open(os.path.join(X509, "p384.pem"), encoding="ascii") as f:
            [der] = x509.read_pem(f.read())
        c = x509.describe(with_subject(
            der,
            [("C", 0x13, b"DE")],
            [("O", 0x14, "Müller AG".encode("latin-1"))],                  # TeletexString
            [("OU", 0x1C, "Zürich".encode("utf-32-be")),                   # UniversalString
             ("OU", 0x1E, "Ops".encode("utf-16-be"))],                     # BMPString, same RDN
            [("CN", 0x0C, "ex.example".encode())]))
        self.assertEqual(c["subject"], "C=DE, O=Müller AG, OU=Zürich+OU=Ops, CN=ex.example")
        self.assertEqual(c["subject_cn"], "ex.example")
        self.assertEqual(c["key"], "ECDSA P-384")

    def test_pem_with_text_around_and_several_certs(self):
        with open(os.path.join(X509, "p256-intermediate.pem")) as a, open(os.path.join(X509, "rsa2048-root.pem")) as b:
            text = "depth 1\n" + a.read() + "\nsome text\n" + b.read()
        certs = x509.read_pem(text)
        self.assertEqual([x509.describe(d)["subject_cn"] for d in certs], ["Example Int P-256", "Example Root RSA"])


if __name__ == "__main__":
    unittest.main()
