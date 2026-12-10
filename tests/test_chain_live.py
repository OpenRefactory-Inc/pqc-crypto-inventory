"""cert-chain.sh and the build against real servers on 127.0.0.1 (issue #18).

Each server is openssl s_server with an RSA leaf for pq.test, issued by an intermediate CA issued by an
RSA root. cert-chain.sh collects what each sends, pinned as step 2 pins a name ("pq.test:PORT
127.0.0.1"), and the build records each intermediate as a certificate finding on the endpoint, rated by
its key, names it in report section 2, flags a server that leaves its intermediate out for review, and
keeps the CBOM valid CycloneDX with the intermediates in it.
Needs OpenSSL 3.5 or newer: set OPENSSL, or have it at /opt/homebrew/bin/openssl or on PATH.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from test_pq_check_live import BASH, OPENSSL, SizeLimitProxy, start_s_server

from pqcinv.classify import classify
from pqcinv.cli import main
from pqcinv.merge import merge
from pqcinv.parsers import parse_dir

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CERT_CHAIN = os.path.join(ROOT, "collectors", "02-network", "cert-chain.sh")

from test_cbom import HAVE_JSONSCHEMA, validator


def openssl(*args, cwd):
    subprocess.run([OPENSSL] + list(args), cwd=cwd, check=True, capture_output=True, timeout=30)


def make_chain(d, int_key):
    """An RSA root, an intermediate CA with INT_KEY (-newkey options) issued by it, and an RSA leaf for
    pq.test issued by the intermediate, in directory D. Returns (leaf key, leaf cert, intermediate cert)."""
    with open(os.path.join(d, "ca.ext"), "w") as f:
        f.write("basicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\n")
    with open(os.path.join(d, "leaf.ext"), "w") as f:
        f.write("basicConstraints=CA:false\nsubjectAltName=DNS:pq.test\n")
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem",
            "-days", "2", "-subj", "/CN=Test-Root", "-addext", "basicConstraints=critical,CA:true", cwd=d)
    openssl("req", "-new", "-newkey", *int_key, "-nodes", "-keyout", "int.key", "-out", "int.csr",
            "-subj", "/CN=Test-Int", cwd=d)
    openssl("x509", "-req", "-in", "int.csr", "-CA", "root.pem", "-CAkey", "root.key", "-out", "int.pem",
            "-days", "2", "-extfile", "ca.ext", cwd=d)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr",
            "-subj", "/CN=pq.test", cwd=d)
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key", "-out", "leaf.pem",
            "-days", "2", "-extfile", "leaf.ext", cwd=d)
    return [os.path.join(d, x) for x in ("leaf.key", "leaf.pem", "int.pem")]


@unittest.skipUnless(OPENSSL, "needs OpenSSL 3.5 or newer (set OPENSSL=/path/to/openssl)")
class CertChainLive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.results = os.path.join(self.tmp, "results", "02-network")
        os.makedirs(self.results)

    def server(self, int_key, send_intermediate=True):
        d = tempfile.mkdtemp(dir=self.tmp)
        key, cert, inter = make_chain(d, int_key)
        return start_s_server(self, key, cert, ["-cert_chain", inter] if send_intermediate else [])

    def collect(self, *ports, secs="10"):
        targets = os.path.join(self.results, "tls-targets.txt")
        with open(targets, "w") as f:
            f.write("".join("pq.test:%d 127.0.0.1\n" % p for p in ports))
        out = os.path.join(self.results, "chains")
        env = dict(os.environ, OPENSSL=OPENSSL, PQ_CHECK_TIMEOUT=secs)
        r = subprocess.run([BASH, CERT_CHAIN, targets, out], env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        return out

    def findings(self):
        raw, _, _ = parse_dir(os.path.join(self.tmp, "results"))
        return merge(classify(raw))

    def build(self, spec="1.6"):
        out = os.path.join(self.tmp, "out-" + spec)
        self.assertEqual(main(["build", os.path.join(self.tmp, "results"), "--out", out, "--cbom-spec", spec]), 0)
        with open(os.path.join(out, "report.md")) as f:
            report = f.read()
        with open(os.path.join(out, "cbom.json")) as f:
            cbom = json.load(f)
        return report, cbom

    def test_p256_intermediate_behind_rsa_leaf(self):
        port = self.server(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        out = self.collect(port)
        with open(os.path.join(out, "pq.test_%d.pem" % port)) as f:
            text = f.read()
        self.assertTrue(text.startswith("# cert-chain target: pq.test:%d\n" % port), text[:200])
        self.assertEqual(text.count("BEGIN CERTIFICATE"), 2)

        fs = self.findings()
        [i] = [f for f in fs if f.attrs.get("role") == "intermediate"]
        self.assertEqual((i.asset, i.port, i.service, i.category), ("pq.test", port, "tls", "certificate"))
        self.assertEqual((i.algorithm, i.risk), ("ECDSA P-256", "ec256-sig"))
        self.assertEqual((i.attrs["depth"], i.attrs["subject"], i.attrs["issuer"]), (1, "CN=Test-Int", "CN=Test-Root"))
        self.assertEqual(i.attrs["signature"], "RSA with SHA-256")
        [leaf] = [f for f in fs if f.attrs.get("role") == "cert_key"]
        self.assertEqual((leaf.algorithm, leaf.risk), ("RSA-2048", "quantum-vulnerable"))
        self.assertFalse([f for f in fs if f.category == "compatibility"])

        report, _ = self.build()
        sec2 = report.split("### 2.")[1].split("\n### 3.")[0]
        self.assertIn("CN=Test-Int", sec2)
        self.assertIn("ECDSA P-256", sec2)
        self.assertNotIn("Check the issuing CA", report)
        fine = sec2.split("own certificate is fine")[1]
        self.assertIn("pq.test", fine)

    def test_server_that_sends_only_its_own_certificate(self):
        # openssl alone can't tell a missing intermediate from a leaf a root issued (roots may be left
        # out), so it is not flagged: the report says what was sent and who issued it. testssl.sh's
        # "chain incomplete" is what flags a missing intermediate (test_chain.py).
        port = self.server(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"], send_intermediate=False)
        self.collect(port)
        fs = self.findings()
        self.assertFalse([f for f in fs if f.attrs.get("role") in ("intermediate", "root")])
        self.assertFalse([f for f in fs if f.category in ("compatibility", "key_exchange")])
        report, cbom = self.build()
        self.assertIn("only its own certificate sent (issuer: CN=Test-Int)", report.split("### 2.")[1])
        self.assertNotIn("does not send its intermediate certificate", report)
        self.assertNotIn("not sent", json.dumps(cbom))

    def test_chain_of_server_that_drops_or_resets_post_quantum_offers(self):
        # OpenSSL 3.5 offers X25519MLKEM768 by default: its ClientHello is too large for some load
        # balancers, which drop or reset it (issue #13). cert-chain.sh then asks again, classical only.
        for mode in ("drop", "reset"):
            with self.subTest(mode=mode):
                proxy = SizeLimitProxy(self.server(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]), mode)
                self.addCleanup(proxy.close)
                out = self.collect(proxy.port, secs="3")
                with open(os.path.join(out, "pq.test_%d.pem" % proxy.port)) as f:
                    self.assertEqual(f.read().count("BEGIN CERTIFICATE"), 2)
                self.assertTrue(any(s > SizeLimitProxy.LIMIT for s in proxy.sizes), proxy.sizes)
                [i] = [f for f in self.findings() if f.attrs.get("role") == "intermediate" and f.port == proxy.port]
                self.assertEqual((i.algorithm, i.attrs["subject"]), ("ECDSA P-256", "CN=Test-Int"))

    def test_rsa_chain_is_quantum_vulnerable(self):
        port = self.server(["rsa:3072"])
        self.collect(port)
        [i] = [f for f in self.findings() if f.attrs.get("role") == "intermediate"]
        self.assertEqual((i.algorithm, i.risk), ("RSA-3072", "quantum-vulnerable"))

    @unittest.skipUnless(HAVE_JSONSCHEMA, "needs jsonschema, rfc3339-validator and rfc3987")
    def test_cbom_with_intermediates_is_valid(self):
        p256 = self.server(["ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        rsa = self.server(["rsa:2048"])
        self.collect(p256, rsa)
        for spec in ("1.6", "1.7"):
            _, bom = self.build(spec)
            validator(spec).validate(bom)
            certs = [c for c in bom["components"] if c.get("cryptoProperties", {}).get("assetType") == "certificate"]
            inter = [c for c in certs if c["name"] == "CN=Test-Int"]
            self.assertEqual(len(inter), 2, [c["name"] for c in certs])
            for c in inter:
                cp = c["cryptoProperties"]["certificateProperties"]
                self.assertEqual(cp["issuerName"], "CN=Test-Root")
                for k in ("notValidBefore", "notValidAfter", "signatureAlgorithmRef", "subjectPublicKeyRef"):
                    self.assertIn(k, cp)
            locs = sorted(o["location"] for c in inter for o in c["evidence"]["occurrences"])
            self.assertEqual(locs, sorted(["pq.test:%d" % p256, "pq.test:%d" % rsa]))
            svc = {s["name"]: s for s in bom["services"]}
            deps = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
            for port in (p256, rsa):
                ref = svc["pq.test:%d" % port]["bom-ref"]
                self.assertTrue(any(r in deps[ref] for r in (c["bom-ref"] for c in inter)))


if __name__ == "__main__":
    unittest.main()
