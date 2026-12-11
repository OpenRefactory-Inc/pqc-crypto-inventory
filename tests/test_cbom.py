"""The CBOM export must be valid CycloneDX and must say the right things.

Schema validation needs a few packages that the tool itself does not:
    pip install jsonschema rfc3339-validator
Without them, the schema tests are skipped and the content tests still run. The schema's
iri-reference format is checked by iri_reference_ok below, not by whichever helper jsonschema finds.
"""
import glob
import ipaddress
import json
import os
import re
import unittest
from urllib.parse import urlsplit

from pqcinv.cbom import algorithm_info, rfc3339, to_cbom
from pqcinv.classify import classify
from pqcinv.merge import merge
from pqcinv.parsers import parse_dir

HERE = os.path.dirname(__file__)
SCHEMAS = os.path.join(HERE, "schema")

try:
    from jsonschema import Draft7Validator, FormatChecker
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7
    HAVE_JSONSCHEMA = "date-time" in FormatChecker().checkers
except ImportError:  # pragma: no cover
    HAVE_JSONSCHEMA = False

# Characters an IRI may not hold as they are (RFC 3987): controls, spaces and <>"{}|\^`.
_IRI_FORBIDDEN = re.compile(r'[\x00-\x20\x7f-\x9f<>"{}|\\^`]')
_BAD_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")


def iri_reference_ok(value):
    """Is VALUE an IRI reference (RFC 3987), as the schema's iri-reference format asks? jsonschema
    leaves this check to rfc3987 or rfc3987-syntax, whichever is installed, and rfc3987-syntax 1.1.0
    rejects a bracketed IPv6 address such as tls://[2001:db8::5]:443 (issue #47)."""
    if not isinstance(value, str):
        return True
    if _IRI_FORBIDDEN.search(value) or _BAD_PERCENT.search(value):
        return False
    try:
        parts = urlsplit(value)
        parts.port  # a port that is not a number from 0 to 65535 raises ValueError
    except ValueError:
        return False
    host = parts.netloc.rpartition("@")[2]
    if host.startswith("["):
        literal, _, rest = host[1:].partition("]")
        if rest and not rest.startswith(":"):
            return False
        try:
            ipaddress.IPv6Address(literal)
        except ValueError:
            return False
    elif "[" in host or "]" in host:
        return False
    return True


def findings():
    raw, _, _ = parse_dir(os.path.join(HERE, "fixtures"))
    return merge(classify(raw))


def validator(spec):
    reg = Registry()
    schemas = {}
    for p in glob.glob(os.path.join(SCHEMAS, "*.json")):
        with open(p, encoding="utf-8") as f:
            s = json.load(f)
        schemas[os.path.basename(p)] = s
        reg = reg.with_resource(s["$id"], Resource.from_contents(s, default_specification=DRAFT7))
    fc = FormatChecker()
    fc.checks("iri-reference")(iri_reference_ok)
    return Draft7Validator(schemas[f"bom-{spec}.schema.json"], registry=reg, format_checker=fc)


def refs_used(bom):
    used = set()

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k in ("algorithmRef", "signatureAlgorithmRef", "subjectPublicKeyRef", "ref"):
                    used.add(v)
                elif k in ("cryptoRefArray", "dependsOn"):
                    used.update(v)
                else:
                    walk(v)
        elif isinstance(o, list):
            for x in o:
                walk(x)
    walk(bom)
    return used


class TestIriReference(unittest.TestCase):
    """The schema's iri-reference check is the tests' own, so it doesn't depend on which helper
    library jsonschema finds (issue #47): rfc3987-syntax 1.1.0 rejects bracketed IPv6 addresses."""

    GOOD = ["tls://[2001:db8::5]:443", "ssh://[2001:db8::5]:22", "https://[::1]/", "tls://192.0.2.10:443",
            "tls://www.example.com:443", "https://example.com/a%20b?q=1#frag", "urn:uuid:123e4567-e89b-12d3",
            "https://bücher.example/straße", "relative/path"]
    BAD = ["tls://[2001:db8::5:443", "tls://[not-an-address]:443", "tls://example.com:99999",
           "tls://example.com:https", "tls://exa mple.com:443", "https://example.com/<x>", "https://example.com/%zz",
           "tls://[2001:db8::5]]:443"]

    def test_accepts_bracketed_ipv6_and_other_valid_addresses(self):
        for s in self.GOOD:
            self.assertTrue(iri_reference_ok(s), s)

    def test_rejects_invalid_addresses(self):
        for s in self.BAD:
            self.assertFalse(iri_reference_ok(s), s)

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator")
    def test_the_schema_check_uses_it(self):
        fc = validator("1.6").format_checker
        self.assertTrue(fc.conforms("tls://[2001:db8::5]:443", "iri-reference"))
        self.assertFalse(fc.conforms("tls://[2001:db8::5:443", "iri-reference"))


class TestCbomSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = findings()

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator")
    def test_valid_cyclonedx_1_6(self):
        errors = [f"{list(e.path)}: {e.message}" for e in validator("1.6").iter_errors(to_cbom(self.f, "1.6"))]
        self.assertEqual(errors, [])

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator")
    def test_valid_cyclonedx_1_7(self):
        errors = [f"{list(e.path)}: {e.message}" for e in validator("1.7").iter_errors(to_cbom(self.f, "1.7"))]
        self.assertEqual(errors, [])

    def test_no_dangling_references(self):
        for spec in ("1.6", "1.7"):
            bom = to_cbom(self.f, spec)
            defined = {c["bom-ref"] for c in bom["components"]} | {s["bom-ref"] for s in bom.get("services", [])}
            self.assertEqual(refs_used(bom) - defined, set(), spec)
            # every component and service appears in the dependency graph
            self.assertEqual({d["ref"] for d in bom["dependencies"]}, defined, spec)

    def test_bom_refs_unique(self):
        bom = to_cbom(self.f)
        refs = [c["bom-ref"] for c in bom["components"]] + [s["bom-ref"] for s in bom.get("services", [])]
        self.assertEqual(len(refs), len(set(refs)))


class TestCbomContent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bom16 = to_cbom(findings(), "1.6")
        cls.bom = to_cbom(findings(), "1.7")
        cls.c = {c["bom-ref"]: c for c in cls.bom["components"]}

    def alg(self, name):
        return self.c[f"crypto/algorithm/{name}"]["cryptoProperties"]

    def test_all_four_asset_types(self):
        types = {c["cryptoProperties"]["assetType"] for c in self.bom["components"] if "cryptoProperties" in c}
        self.assertEqual(types, {"algorithm", "certificate", "protocol", "related-crypto-material"})

    def test_hybrid_mlkem(self):
        ap = self.alg("X25519MLKEM768")["algorithmProperties"]
        self.assertEqual(ap["primitive"], "kem")
        self.assertEqual(ap["nistQuantumSecurityLevel"], 3)
        self.assertEqual(ap["algorithmFamily"], "ML-KEM")

    def test_mldsa(self):
        cp = self.alg("ML-DSA-65")
        self.assertEqual(cp["algorithmProperties"]["nistQuantumSecurityLevel"], 3)
        self.assertEqual(cp["oid"], "2.16.840.1.101.3.4.3.18")

    def test_p256(self):
        cp = self.alg("ECDSA_P-256")
        ap = cp["algorithmProperties"]
        self.assertEqual((ap["primitive"], ap["curve"], ap["ellipticCurve"]), ("signature", "P-256", "nist/P-256"))
        self.assertEqual((ap["classicalSecurityLevel"], ap["nistQuantumSecurityLevel"]), (128, 0))
        self.assertEqual(cp["oid"], "1.2.840.10045.3.1.7")
        risk = {p["name"]: p["value"] for p in self.c["crypto/algorithm/ECDSA_P-256"]["properties"]}
        self.assertEqual(risk["pqcinv:risk"], "ec256-sig")

    def test_x25519_key_agreement(self):
        ap = self.alg("X25519")["algorithmProperties"]
        self.assertEqual((ap["primitive"], ap["algorithmFamily"]), ("key-agree", "ECDH"))

    def test_certificate_links(self):
        cert = next(c for r, c in self.c.items() if r.startswith("crypto/certificate/127.0.0.1:8443"))
        cp = cert["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cp["subjectName"], "CN=ec.lab.local")
        self.assertEqual(cp["notValidAfter"], "2027-01-05T23:21:16Z")
        key = self.c[cp["subjectPublicKeyRef"]]["cryptoProperties"]["relatedCryptoMaterialProperties"]
        self.assertEqual((key["type"], key["size"]), ("public-key", 256))
        self.assertEqual(key["algorithmRef"], "crypto/algorithm/ECDSA_P-256")
        self.assertEqual(cp["signatureAlgorithmRef"], "crypto/algorithm/ECDSA_with_SHA-256")

    def test_tls12_has_no_kem(self):
        proto = self.c["crypto/protocol/127.0.0.1:10443/TLS_1.2"]["cryptoProperties"]["protocolProperties"]
        self.assertNotIn("crypto/algorithm/X25519MLKEM768", proto.get("cryptoRefArray", []))
        proto13 = self.c["crypto/protocol/127.0.0.1:10443/TLS_1.3"]["cryptoProperties"]["protocolProperties"]
        self.assertIn("crypto/algorithm/X25519MLKEM768", proto13["cryptoRefArray"])

    def test_services(self):
        svc = {s["name"]: s for s in self.bom["services"]}
        props = {p["name"]: p["value"] for p in svc["127.0.0.1:10443"]["properties"]}
        self.assertEqual(props["pqcinv:pq-key-exchange"], "yes")
        props = {p["name"]: p["value"] for p in svc["127.0.0.1:8443"]["properties"]}
        self.assertEqual(props["pqcinv:pq-key-exchange"], "no")
        self.assertIn("api-alb:443", svc)
        self.assertIn("VPNCo Gateway", svc)

    def test_kms_keys(self):
        k = next(c for r, c in self.c.items() if r.startswith("crypto/key/kms:us-east-1:1111"))
        self.assertEqual(k["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"], "secret-key")

    def test_libraries(self):
        libs = [c for c in self.bom["components"] if c["type"] == "library"]
        self.assertTrue(any(c["name"] == "OpenSSL" and c.get("version") == "3.0.13" for c in libs))

    def test_1_6_has_no_1_7_fields(self):
        text = json.dumps(self.bom16)
        for field in ("algorithmFamily", "ellipticCurve", "serialNumber\": \"0", "fingerprint"):
            self.assertNotIn(field, text)


class TestHelpers(unittest.TestCase):
    def test_rfc3339(self):
        self.assertEqual(rfc3339("2027-01-05T23:21:16"), "2027-01-05T23:21:16Z")      # nmap
        self.assertEqual(rfc3339("2027-01-05 23:21"), "2027-01-05T23:21:00Z")         # testssl
        self.assertEqual(rfc3339("2027-06-01T00:00:00Z"), "2027-06-01T00:00:00Z")     # AWS
        self.assertEqual(rfc3339("2027-06-01T02:00:00+02:00"), "2027-06-01T00:00:00Z")
        self.assertIsNone(rfc3339("next tuesday"))

    def test_algorithm_info(self):
        self.assertEqual(algorithm_info("RSA-2048")["classicalSecurityLevel"], 112)
        self.assertEqual(algorithm_info("RSA-2048", "ENCRYPT_DECRYPT")["primitive"], "pke")
        self.assertEqual(algorithm_info("ML-KEM-1024")["nistQuantumSecurityLevel"], 5)
        self.assertEqual(algorithm_info("AES-256")["nistQuantumSecurityLevel"], 5)
        self.assertEqual(algorithm_info("sntrup761x25519 (hybrid PQ)")["primitive"], "kem")
        self.assertEqual(algorithm_info("something new")["primitive"], "unknown")


if __name__ == "__main__":
    unittest.main()
