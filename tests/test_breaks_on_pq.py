"""A server that breaks on post-quantum offers is a problem today, not "could not be checked" (issue #13)."""
import os
import shutil
import tempfile
import unittest

from pqcinv.cbom import to_cbom
from pqcinv.classify import classify
from pqcinv.merge import merge, rollup
from pqcinv.parsers import pqcheck
from pqcinv.report import ASSET_COLUMNS, markdown
from test_cbom import HAVE_JSONSCHEMA, validator

HEADER = "target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group,breaks_on_pq\n"
BREAKS = "breaks when offered post-quantum key exchange"
CLASSICAL_ONLY = "agreed only when no post-quantum group was offered"
CSV = (HEADER +
       "broken.test:443,no,X25519,%s,%s,,yes\n" % (BREAKS, CLASSICAL_ONLY) +
       "small.test:443,yes,X25519,,%s,MLKEM512,yes\n" % CLASSICAL_ONLY +
       "fine.test:443,yes,X25519MLKEM768,,,X25519MLKEM768,\n"
       "classic.test:443,no,X25519,refused every post-quantum group OpenSSL 3.6.3 could offer (6),,,\n")
REASON = ("Browsers that offer post-quantum key exchange (current Chrome, Firefox and Edge) may fail to "
          "connect: this server drops or resets connections that offer it, usually because of an old load "
          "balancer, firewall or TLS library.")


class Csv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def parse(self, text=CSV):
        path = os.path.join(self.tmp, "pq-check.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return classify(pqcheck.parse(path))

    def merged(self):
        return merge(self.parse())


class Parse(Csv):
    def test_breaks_is_a_weak_now_finding_beside_the_classical_group(self):
        fs = [f for f in self.parse() if f.asset == "broken.test"]
        self.assertEqual([(f.category, f.algorithm, f.risk) for f in fs],
                         [("compatibility", BREAKS, "weak-now"), ("key_exchange", "X25519", "ec256")])
        self.assertEqual(fs[0].reason, REASON)
        self.assertEqual(fs[0].port, 443)
        self.assertEqual(fs[1].detail, "X25519 agreed only when no post-quantum group was offered")
        self.assertTrue(fs[1].attrs.get("default"))

    def test_breaks_detail_is_true_whether_or_not_the_default_handshake_ran(self):
        # A time out on X25519MLKEM768 skips the default handshake, so the detail must not say it
        # got no answer.
        fs = [f for f in self.parse() if f.category == "compatibility"]
        self.assertEqual({f.detail for f in fs},
                         {"no answer to post-quantum offers; answered a classical-only offer"})

    def test_breaks_with_a_too_small_dh_key_keeps_both_facts(self):
        fs = self.parse(HEADER + "weak.test:443,no,DH-1024,%s,%s; client refused the key as too small; "
                        "size read at security level 0,,yes\n" % (BREAKS, CLASSICAL_ONLY))
        kx = [f for f in fs if f.category == "key_exchange"]
        self.assertEqual([(f.algorithm, f.detail) for f in kx],
                         [("DH-1024", "DH-1024 agreed only when no post-quantum group was offered; a normal "
                           "OpenSSL 3 client refuses this key as too small; size read at security level 0")])

    def test_accepted_small_group_is_still_pq_ready_and_still_breaks(self):
        fs = [(f.category, f.algorithm, f.risk) for f in self.parse() if f.asset == "small.test"]
        self.assertEqual(fs, [("key_exchange", "ML-KEM-512", "pq-ready"), ("compatibility", BREAKS, "weak-now"),
                              ("key_exchange", "X25519", "ec256")])

    def test_blank_or_missing_column_does_not_break(self):
        fs = self.parse()
        self.assertEqual({f.asset for f in fs if f.category == "compatibility"}, {"broken.test", "small.test"})
        old = self.parse("target,pq_hybrid_accepted,default_group,pq_detail,default_detail,pq_group\n"
                         "a.test:443,no,X25519,server refused,,\n")
        self.assertEqual([(f.category, f.algorithm) for f in old], [("key_exchange", "X25519")])


class Rollup(Csv):
    def rows(self):
        return {r["asset"]: r for r in rollup(self.merged())}

    def test_breaking_is_not_a_key_exchange(self):
        rows = self.rows()
        self.assertEqual({a: r["pq_key_exchange"] for a, r in rows.items()},
                         {"broken.test": "no", "small.test": "yes", "fine.test": "yes", "classic.test": "no"})
        self.assertEqual(rows["broken.test"]["key_exchange"], "X25519")
        self.assertEqual(rows["broken.test"]["worst_risk"], "weak-now")

    def test_notes_say_it_breaks(self):
        rows = self.rows()
        self.assertEqual([a for a, r in rows.items() if r["breaks_on_pq"]], ["broken.test", "small.test"])
        for a in ("broken.test", "small.test"):
            self.assertIn("Breaks when a client offers post-quantum key exchange", rows[a]["notes"])
            self.assertNotIn("a default connection still uses", rows[a]["notes"])
        self.assertNotIn("breaks_on_pq", ASSET_COLUMNS)


class Cbom(Csv):
    def test_breaking_is_not_a_crypto_asset_and_adds_no_service(self):
        bom = to_cbom(self.merged())
        names = [c["name"] for c in bom["components"]]
        self.assertFalse([n for n in names if "breaks" in n], names)
        self.assertEqual(sorted(s["name"] for s in bom["services"]),
                         ["broken.test:443", "classic.test:443", "fine.test:443", "small.test:443"])
        only = [f for f in self.merged() if f.category == "compatibility"]
        self.assertEqual(to_cbom(only).get("services", []), [])

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator rfc3987")
    def test_valid_cyclonedx(self):
        for spec in ("1.6", "1.7"):
            errors = [f"{list(e.path)}: {e.message}" for e in validator(spec).iter_errors(to_cbom(self.merged(), spec))]
            self.assertEqual(errors, [], spec)


class Report(Csv):
    def report(self):
        fs = self.merged()
        return markdown(fs, rollup(fs), {"pq-check": 1})

    def test_headline_and_section_before_the_endpoints_without_post_quantum(self):
        md = self.report()
        self.assertIn("**2 endpoints** break when a client offers post-quantum key exchange", md)
        title = "## Endpoints that break on post-quantum offers\n"
        self.assertIn(title, md)
        self.assertLess(md.index(title), md.index("## Endpoints without post-quantum key exchange"))
        section = md.split(title, 1)[1].split("\n## ", 1)[0]
        rows = sorted(line for line in section.splitlines() if line.startswith("| ") and ".test" in line)
        self.assertEqual(rows, ["| broken.test | 443 | tls | X25519 |", "| small.test | 443 | tls | X25519 |"])
        self.assertIn("Chrome, Firefox and Edge", section)

    def test_no_section_when_nothing_breaks(self):
        fs = merge(self.parse(HEADER + "fine.test:443,yes,X25519MLKEM768,,,X25519MLKEM768,\n"))
        md = markdown(fs, rollup(fs), {"pq-check": 1})
        self.assertNotIn("break", md.split("## What to fix first", 1)[0])


if __name__ == "__main__":
    unittest.main()
