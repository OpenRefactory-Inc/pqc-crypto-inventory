"""The certificate chain behind each site (issue #18).

testssl.sh 3.2 writes each intermediate certificate a server sends as a PEM (intermediate_cert <#1>), but
not its key or signature algorithm, and says "failed (chain incomplete)." in cert_chain_of_trust when the
server leaves an intermediate out. The samples in tests/fixtures/chain are real testssl.sh 3.2.0 output for
an openssl s_server on 127.0.0.1 with an RSA leaf signed by a P-256 intermediate signed by an RSA root,
sending the intermediate (testssl-chain-p256.json) and not sending it (testssl-chain-incomplete.json).
"""
import base64
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from pqcinv.classify import classify
from pqcinv.cli import main
from pqcinv.merge import merge, rollup
from pqcinv import x509
from pqcinv.parsers import chain, testssl

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHAIN = os.path.join(HERE, "fixtures", "chain")
X509 = os.path.join(HERE, "fixtures", "x509")
REAL = os.path.join(HERE, "fixtures", "real")
BASH = shutil.which("bash") or "/bin/bash"


def parsed(name):
    return merge(classify(testssl.parse(os.path.join(CHAIN, name))))


def intermediates(findings):
    return [f for f in findings if f.category == "certificate" and f.attrs.get("role") in ("intermediate", "root")]


class TestsslChain(unittest.TestCase):
    def test_intermediate_is_its_own_certificate_finding(self):
        fs = parsed("testssl-chain-p256.json")
        [i] = intermediates(fs)
        self.assertEqual((i.asset, i.port, i.service), ("pq.test", 47601, "tls"))
        self.assertEqual(i.algorithm, "ECDSA P-256")
        self.assertEqual(i.risk, "ec256-sig")
        a = i.attrs
        self.assertEqual(a["role"], "intermediate")
        self.assertEqual(a["depth"], 1)
        self.assertEqual(a["subject"], "CN=Test-Int-P256")
        self.assertEqual(a["issuer"], "CN=Test-Root")
        self.assertEqual(a["key"], "ECDSA P-256")
        self.assertEqual(a["signature"], "RSA with SHA-256")
        self.assertEqual(a["not_after"], "2026-12-11T10:29:03Z")
        self.assertEqual(a["fingerprint_sha256"],
                         "7F41DF9807D7368C8533CC2318480CBACE4E743F4CD5536E6959DFA53CA8BC56")
        # The site's own certificate is still there, and rated on its own.
        [leaf] = [f for f in fs if f.category == "certificate" and f.attrs.get("role") == "cert_key"]
        self.assertEqual((leaf.algorithm, leaf.risk), ("RSA-2048", "quantum-vulnerable"))
        self.assertFalse([f for f in fs if f.category == "compatibility"])

    def test_chain_incomplete_is_flagged_for_review(self):
        fs = parsed("testssl-chain-incomplete.json")
        self.assertEqual(intermediates(fs), [])
        [c] = [f for f in fs if f.category == "compatibility"]
        self.assertEqual((c.asset, c.port, c.service), ("pq.test", 47602, "tls"))
        self.assertTrue(c.attrs.get("chain_incomplete"))
        self.assertEqual(c.risk, "review")
        self.assertIn("does not send its intermediate certificate", c.reason)

    def test_incomplete_chain_is_not_breaking_on_post_quantum(self):
        [row] = [r for r in rollup(parsed("testssl-chain-incomplete.json")) if r["port"] == 47602]
        self.assertFalse(row["breaks_on_pq"])
        self.assertNotIn("post-quantum key exchange: browsers", row["notes"])
        self.assertIn("Does not send its intermediate certificate", row["notes"])

    def test_same_intermediate_from_testssl_and_openssl_is_one_finding(self):
        # cert-chain.sh's file for the same server: its own certificate is not in the testssl.sh JSON, so
        # the intermediate stands in for it; only the certificates after the first are its chain.
        with open(os.path.join(CHAIN, "testssl-chain-p256.json")) as f:
            pem = next(e["finding"] for e in json.load(f) if e["id"] == "intermediate_cert <#1>")
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write("# cert-chain target: pq.test:47601\n# cert-chain address: 127.0.0.1\n" + pem + "\n" + pem + "\n")
        self.addCleanup(os.unlink, f.name)
        raw = testssl.parse(os.path.join(CHAIN, "testssl-chain-p256.json")) + chain.parse(f.name)
        [i] = intermediates(merge(classify(raw)))
        self.assertEqual(i.sources, ["openssl", "testssl"])
        self.assertEqual(i.attrs["depth"], 1)


def pem(name):
    with open(os.path.join(X509, name), encoding="ascii") as f:
        return f.read()


class Results:
    """A results folder in a temporary directory, built with "pqcinv build"."""

    def __init__(self, test):
        self.tmp = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.tmp)
        self.test = test
        self.dir = os.path.join(self.tmp, "results", "02-network")
        os.makedirs(os.path.join(self.dir, "chains"))

    def chain_file(self, target, *pems):
        path = os.path.join(self.dir, "chains", target.replace(":", "_") + ".pem")
        with open(path, "w") as f:
            f.write("# cert-chain target: %s\n" % target + "\n".join(pems))
        return path

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(text)

    def report(self):
        out = os.path.join(self.tmp, "out")
        self.test.assertEqual(main(["build", os.path.join(self.tmp, "results"), "--out", out]), 0)
        with open(os.path.join(out, "report.md")) as f:
            return f.read()


def section2(report):
    return report.split("### 2.")[1].split("\n### 3.")[0]


class OpensslChain(unittest.TestCase):
    def test_leaf_issued_by_a_root_is_a_complete_chain(self):
        # Roots may be left out, so a server whose own certificate a root issued sends a complete chain by
        # sending only its own. From the openssl collection alone that can't be told apart from a missing
        # intermediate, so nothing is flagged; the report says only what was sent, and by whom it was issued.
        r = Results(self)
        path = r.chain_file("site.test:443", pem("p256-intermediate.pem"))
        fs = merge(classify(chain.parse(path)))
        self.assertFalse([f for f in fs if f.category == "compatibility"])
        [leaf] = fs
        self.assertEqual((leaf.attrs["role"], leaf.algorithm), ("cert_key", "ECDSA P-256"))
        sec2 = section2(r.report())
        self.assertIn("only its own certificate sent (issuer: C=US, O=Example Labs, CN=Example Root RSA)", sec2)
        self.assertNotIn("not sent", sec2)


GARBLED = "-----BEGIN CERTIFICATE-----\nMIIBnot-a-certificate\n-----END CERTIFICATE-----"


def truncated(name):
    """The PEM of fixture NAME with its DER cut in half."""
    der = x509.read_pem(pem(name))[0]
    return ("-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der[:len(der) // 2]).decode()
            + "-----END CERTIFICATE-----")


class UnreadableCertificate(unittest.TestCase):
    """A certificate the reader can't read is skipped with a warning; the rest of the file is still read."""

    def quietly(self, fn, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            got = fn(*args)
        return got, err.getvalue()

    def with_intermediate(self, finding):
        with open(os.path.join(CHAIN, "testssl-chain-p256.json")) as f:
            data = json.load(f)
        for e in data:
            if e["id"] == "intermediate_cert <#1>":
                e["finding"] = finding
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        with tmp:
            json.dump(data, tmp)
        self.addCleanup(os.unlink, tmp.name)
        return tmp.name

    def test_testssl_file_with_garbled_or_truncated_intermediate(self):
        whole = classify(testssl.parse(os.path.join(CHAIN, "testssl-chain-p256.json")))
        for bad in (GARBLED, truncated("p256-intermediate.pem")):
            with self.subTest(bad=bad[:40]):
                path = self.with_intermediate(bad)
                fs, err = self.quietly(testssl.parse, path)
                fs = classify(fs)
                self.assertEqual(intermediates(fs), [])
                self.assertEqual(len(fs), len(whole) - 1)
                [leaf] = [f for f in fs if f.attrs.get("role") == "cert_key"]
                self.assertEqual(leaf.algorithm, "RSA-2048")
                self.assertIn("warning:", err)
                self.assertIn(path, err)

    def test_chain_file_with_an_unreadable_certificate(self):
        r = Results(self)
        for bad in (GARBLED, truncated("p384.pem")):
            with self.subTest(bad=bad[:40]):
                path = r.chain_file("site.test:443", pem("p256-intermediate.pem"), bad, pem("rsa2048-root.pem"))
                fs, err = self.quietly(chain.parse, path)
                self.assertEqual([(f.attrs["role"], f.attrs.get("depth"), f.algorithm) for f in fs],
                                 [("cert_key", None, "ECDSA P-256"), ("root", 2, "RSA-2048")])
                self.assertIn("warning:", err)
                self.assertIn(path, err)

    def test_chain_file_with_a_date_without_seconds(self):
        from test_x509 import UTC, with_times
        der = with_times(x509.read_pem(pem("rsa2048-root.pem"))[0], (UTC, "2612091033Z"), (UTC, "2701091033Z"))
        root = ("-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der).decode() + "-----END CERTIFICATE-----")
        r = Results(self)
        path = r.chain_file("site.test:443", pem("p256-intermediate.pem"), root)
        fs, err = self.quietly(chain.parse, path)
        self.assertEqual([(f.attrs["role"], f.attrs["not_after"]) for f in fs],
                         [("cert_key", "2126-11-15T10:33:53Z"), ("root", "2027-01-09T10:33:00Z")])
        self.assertEqual(err, "")

    def test_chain_file_whose_own_certificate_is_unreadable(self):
        r = Results(self)
        path = r.chain_file("site.test:443", GARBLED, pem("p256-intermediate.pem"))
        fs, err = self.quietly(chain.parse, path)
        self.assertEqual([(f.attrs["role"], f.algorithm) for f in fs], [("intermediate", "ECDSA P-256")])
        self.assertIn("warning:", err)


class RsaPss(unittest.TestCase):
    def test_rsa_pss_certificates_are_rated_as_rsa_of_their_size(self):
        r = Results(self)
        path = r.chain_file("site.test:443", pem("rsa-pss2048.pem"), pem("rsa-pss2048.pem"))
        fs = classify(chain.parse(path))
        self.assertEqual([(f.attrs["role"], f.algorithm, f.attrs.get("key_type"), f.attrs.get("key_bits"), f.risk)
                          for f in fs],
                         [("cert_key", "RSA-2048", "RSA-PSS", 2048, "quantum-vulnerable"),
                          ("root", "RSA-2048", "RSA-PSS", 2048, "quantum-vulnerable")])
        [plain] = chain.parse(r.chain_file("plain.test:443", pem("rsa2048-root.pem")))
        self.assertNotIn("key_type", plain.attrs)      # only a PSS key says so


class Section2WithoutChain(unittest.TestCase):
    def test_site_with_no_chain_recorded_is_named_for_a_check_by_hand(self):
        # testssl.sh's view of a P-256 site, issued by a CA, with no chain recorded for it (cert-chain.sh
        # failed and testssl.sh ran without its chain): its intermediates are unknown.
        with open(os.path.join(REAL, "testssl-lab-ec.json")) as f:
            data = json.load(f)
        data = [e for e in data if not e["id"].startswith(("intermediate_cert", "cert_chain_of_trust"))]
        for e in data:
            if e["id"].startswith("cert_caIssuers"):
                e["finding"] = "Example Issuing CA"
        r = Results(self)
        r.write("testssl-ec.json", json.dumps(data))
        sec2 = section2(r.report())
        self.assertIn("ECDSA P-256", sec2)
        line = next(l for l in sec2.splitlines() if "not recorded" in l and "by hand" in l)
        self.assertIn("127.0.0.1:8443", line)

    def test_self_signed_site_is_not_named(self):
        r = Results(self)
        with open(os.path.join(REAL, "testssl-lab-ec.json")) as f:
            r.write("testssl-ec.json", f.read())
        sec2 = section2(r.report())
        self.assertIn("ECDSA P-256", sec2)
        self.assertNotIn("by hand", sec2)


class ScanNetworkCollectsChains(unittest.TestCase):
    """scan-network.sh runs cert-chain.sh on the TLS targets after pq-check.sh, and goes on if it fails."""

    def test_runs_cert_chain_and_warns_when_it_fails(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        net = os.path.join(tmp, "collectors", "02-network")
        os.makedirs(net)
        shutil.copy(os.path.join(ROOT, "collectors", "common.sh"), os.path.join(tmp, "collectors"))
        shutil.copy(os.path.join(ROOT, "collectors", "02-network", "scan-network.sh"), net)
        bin_ = os.path.join(tmp, "bin")
        os.mkdir(bin_)
        seen = os.path.join(tmp, "seen.txt")

        def script(path, body):
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, 0o755)
        xml = ('<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports>'
               '<port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/>'
               '</port></ports></host></nmaprun>')
        script(os.path.join(bin_, "nmap"), '#!/bin/sh\nwhile [ "$1" != -oX ]; do shift; done\n'
                                           "printf '%%s\\n' '%s' > \"$2\"\n" % xml)
        script(os.path.join(net, "pq-check.sh"), "#!/bin/sh\necho target\n")
        script(os.path.join(net, "cert-chain.sh"),
               '#!/bin/sh\necho "$(basename "$2")" > "%s"\ncat "$1" >> "%s"\necho "cert-chain: broke" >&2\nexit 1\n'
               % (seen, seen))
        results = os.path.join(tmp, "results")
        config = os.path.join(tmp, "config.env")
        with open(config, "w") as f:
            f.write('SCAN_I_HAVE_PERMISSION=yes\nRESULTS_DIR="%s"\nSCAN_RANGES=127.0.0.1\nSCAN_PORTS=443\n'
                    'TESTSSL=no-such-testssl\nSCAN_HOSTNAMES=no\n' % results)
        env = {"PATH": bin_ + ":/usr/bin:/bin", "HOME": tmp, "PQCINV_CONFIG": config, "PYTHONPATH": ROOT}
        r = subprocess.run([BASH, os.path.join(net, "scan-network.sh")], env=env, capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("cert-chain.sh failed", r.stderr)
        with open(seen) as f:
            self.assertEqual(f.read(), "chains\n127.0.0.1:443\n")


if __name__ == "__main__":
    unittest.main()
