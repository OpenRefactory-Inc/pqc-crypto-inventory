"""An endpoint pq-check.sh could not check is unknown, not "no post-quantum key exchange" (issue #6)."""
import os
import shutil
import tempfile
import unittest

from pqcinv.cbom import to_cbom
from pqcinv.classify import classify
from pqcinv.merge import merge, rollup
from pqcinv.model import Finding
from pqcinv.parsers import pqcheck
from pqcinv.report import ASSET_COLUMNS, markdown, write_csv
from test_cbom import HAVE_JSONSCHEMA, validator


class Csv(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def parse(self, text):
        path = os.path.join(self.tmp, "pq-check.csv")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return classify(pqcheck.parse(path))


class ParsePqCheck(Csv):
    def test_yes_no_unknown(self):
        fs = self.parse("target,pq_hybrid_accepted,default_group,pq_detail\n"
                        "a.test:443,yes,X25519MLKEM768,\n"
                        "b.test:443,no,X25519,server refused\n"
                        "c.test:443,unknown,,timed out\n")
        got = [(f.asset, f.category, f.algorithm, f.risk) for f in fs]
        self.assertEqual(got, [
            ("a.test", "key_exchange", "X25519MLKEM768", "pq-ready"),
            ("a.test", "key_exchange", "X25519MLKEM768", "pq-ready"),
            ("b.test", "key_exchange", "X25519", "ec256"),
            ("c.test", "check", "post-quantum key exchange: unknown", "review"),
        ])
        c = fs[-1]
        self.assertEqual(c.port, 443)
        self.assertEqual(c.attrs, {"pq_probe": "unknown", "pq_detail": "timed out"})
        self.assertEqual(c.reason, "Couldn't tell whether this server supports post-quantum key exchange: "
                                   "timed out. Check it again.")

    def test_unknown_keeps_the_default_group_it_saw(self):
        fs = self.parse("target,pq_hybrid_accepted,default_group,pq_detail\n"
                        "c.test:443,unknown,X25519,connection reset\n")
        self.assertEqual([(f.category, f.algorithm) for f in fs],
                         [("check", "post-quantum key exchange: unknown"), ("key_exchange", "X25519")])

    def test_unknown_without_a_reason(self):
        fs = self.parse("target,pq_hybrid_accepted,default_group,pq_detail\nc.test:443,unknown,,\n")
        self.assertEqual(fs[0].reason, "Couldn't tell whether this server supports post-quantum key exchange. "
                                       "Check it again.")

    def test_old_three_column_csv(self):
        fs = self.parse("target,pq_hybrid_accepted,default_group\n"
                        "a.test:443,yes,X25519MLKEM768\n"
                        "b.test:443,no,X25519\n")
        self.assertEqual([(f.asset, f.algorithm) for f in fs],
                         [("a.test", "X25519MLKEM768"), ("a.test", "X25519MLKEM768"), ("b.test", "X25519")])

    def test_null_default_group_is_not_a_key_exchange(self):
        fs = self.parse("target,pq_hybrid_accepted,default_group\nc.test:443,no,<NULL>\n")
        self.assertEqual(fs, [])


CSV = ("target,pq_hybrid_accepted,default_group,pq_detail\n"
       "yes.test:443,yes,X25519MLKEM768,\n"
       "no.test:443,no,X25519,server refused\n"
       "slow.test:443,unknown,,timed out\n"
       "flaky.test:443,unknown,X25519,connection reset\n")


class Rollup(Csv):
    def rows(self, extra=()):
        fs = merge(classify(self.parse(CSV) + list(extra)))
        return {r["asset"]: r for r in rollup(fs)}

    def test_pq_key_exchange_is_yes_no_or_unknown(self):
        rows = self.rows()
        self.assertEqual({a: r["pq_key_exchange"] for a, r in rows.items()},
                         {"yes.test": "yes", "no.test": "no", "slow.test": "unknown", "flaky.test": "unknown"})

    def test_unknown_says_why_and_not_that_nothing_was_offered(self):
        rows = self.rows()
        for asset in ("slow.test", "flaky.test"):
            self.assertNotIn("No post-quantum key exchange offered or seen.", rows[asset]["notes"])
            self.assertEqual(rows[asset]["other"], "")
        self.assertIn("Couldn't tell whether this server supports post-quantum key exchange: timed out.",
                      rows["slow.test"]["notes"])
        self.assertEqual(rows["slow.test"]["worst_risk"], "review")
        self.assertIn("No post-quantum key exchange offered or seen.", rows["no.test"]["notes"])

    def test_another_source_that_saw_post_quantum_wins_over_unknown(self):
        seen = Finding("slow.test", "key_exchange", "X25519MLKEM768", "testssl", 443, "tls")
        self.assertEqual(self.rows([seen])["slow.test"]["pq_key_exchange"], "yes")


class DefiniteAnswerBeatsUnknown(Csv):
    """unknown from pq-check.sh does not override what another source settled (review of #6)."""
    SLOW = "target,pq_hybrid_accepted,default_group,pq_detail\nslow.test:443,unknown,,timed out\n"

    def answers(self, extra):
        fs = merge(classify(self.parse(self.SLOW) + list(extra)))
        row = {r["asset"]: r for r in rollup(fs)}["slow.test"]
        svc = {s["name"]: {p["name"]: p["value"] for p in s.get("properties", [])}
               for s in to_cbom(fs)["services"]}["slow.test:443"]
        return row, svc["pqcinv:pq-key-exchange"]

    def assert_answer(self, extra, want):
        row, cbom = self.answers(extra)
        self.assertEqual((row["pq_key_exchange"], cbom), (want, want))
        return row

    def test_no_tls13_is_no(self):
        row = self.assert_answer([Finding("slow.test", "protocol", "TLS 1.2", "nmap", 443, "tls")], "no")
        self.assertIn("No post-quantum key exchange offered or seen.", row["notes"])
        self.assertNotIn("timed out", row["notes"])

    def test_testssl_groups_without_post_quantum_is_no(self):
        row = self.assert_answer([Finding("slow.test", "protocol", "TLS 1.3", "testssl", 443, "tls"),
                                  Finding("slow.test", "key_exchange", "X25519", "testssl", 443, "tls")], "no")
        self.assertIn("No post-quantum key exchange offered or seen.", row["notes"])

    def test_nmap_groups_alone_stay_unknown(self):
        # nmap 7.94 does not know the post-quantum groups, so its list is not the whole story.
        self.assert_answer([Finding("slow.test", "protocol", "TLS 1.3", "nmap", 443, "tls"),
                            Finding("slow.test", "key_exchange", "X25519", "nmap", 443, "tls")], "unknown")

    def test_post_quantum_seen_is_yes(self):
        self.assert_answer([Finding("slow.test", "protocol", "TLS 1.2", "nmap", 443, "tls"),
                            Finding("slow.test", "key_exchange", "X25519MLKEM768", "zeek", 443, "tls")], "yes")


class Cbom(Csv):
    def bom(self, spec="1.6"):
        seen = Finding("flaky.test", "key_exchange", "X25519MLKEM768", "testssl", 443, "tls")
        return to_cbom(merge(classify(self.parse(CSV) + [seen])), spec)

    def test_service_pq_key_exchange(self):
        props = {s["name"]: {p["name"]: p["value"] for p in s.get("properties", [])}
                 for s in self.bom()["services"]}
        self.assertEqual({name: p["pqcinv:pq-key-exchange"] for name, p in props.items()},
                         {"yes.test:443": "yes", "no.test:443": "no", "flaky.test:443": "yes"})

    def test_endpoint_with_only_the_check_gets_no_service(self):
        # slow.test has nothing but the unknown check: nothing was seen there to put in a CBOM.
        bom = self.bom()
        self.assertNotIn("slow.test:443", [s["name"] for s in bom["services"]])
        self.assertIn("slow.test", [r["asset"] for r in rollup(merge(classify(self.parse(CSV))))])

    def test_the_check_is_not_a_crypto_asset(self):
        names = [c["name"] for c in self.bom()["components"]]
        self.assertFalse([n for n in names if "post-quantum key exchange" in n or "unknown" in n], names)

    @unittest.skipUnless(HAVE_JSONSCHEMA, "pip install jsonschema rfc3339-validator rfc3987")
    def test_valid_cyclonedx(self):
        for spec in ("1.6", "1.7"):
            errors = [f"{list(e.path)}: {e.message}" for e in validator(spec).iter_errors(self.bom(spec))]
            self.assertEqual(errors, [], spec)


class Report(Csv):
    def report(self):
        fs = merge(classify(self.parse(CSV)))
        return markdown(fs, rollup(fs), {"pq-check": 1})

    def test_unknown_endpoints_are_not_counted_as_without_post_quantum(self):
        self.assertIn("**1 of 2 endpoints** do not support post-quantum key exchange.", self.report())

    def test_unknown_endpoints_are_listed_with_the_reason(self):
        md = self.report()
        self.assertIn("**2 endpoints** could not be checked", md)
        section = md.split("## Endpoints that could not be checked\n", 1)[1].split("\n## ", 1)[0]
        rows = [line for line in section.splitlines() if line.startswith("| ") and "test" in line]
        self.assertEqual(len(rows), 2, section)
        self.assertTrue(any("slow.test" in r and "timed out" in r for r in rows), rows)
        self.assertTrue(any("flaky.test" in r and "connection reset" in r for r in rows), rows)
        without = md.split("## Endpoints without post-quantum key exchange\n", 1)[1].split("\n## ", 1)[0]
        self.assertNotIn("slow.test", without)
        self.assertNotIn("flaky.test", without)

    def test_why_is_only_the_reason(self):
        section = self.report().split("## Endpoints that could not be checked\n", 1)[1].split("\n## ", 1)[0]
        rows = sorted(line for line in section.splitlines() if line.startswith("| ") and "test" in line)
        self.assertEqual(rows, ["| flaky.test | 443 | tls | connection reset |",
                                "| slow.test | 443 | tls | timed out |"])

    def test_reasons_are_not_an_assets_csv_column(self):
        fs = merge(classify(self.parse(CSV)))
        rows = {r["asset"]: r for r in rollup(fs)}
        self.assertEqual(rows["slow.test"]["pq_unknown_reasons"], "timed out")
        self.assertEqual(rows["no.test"]["pq_unknown_reasons"], "")
        path = os.path.join(self.tmp, "assets.csv")
        write_csv(list(rows.values()), path, ASSET_COLUMNS)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.readline().strip().split(","), ASSET_COLUMNS)
        self.assertNotIn("pq_unknown_reasons", ASSET_COLUMNS)

    def test_no_section_when_every_endpoint_was_checked(self):
        fs = merge(classify(self.parse("target,pq_hybrid_accepted,default_group\nb.test:443,no,X25519\n")))
        md = markdown(fs, rollup(fs), {"pq-check": 1})
        self.assertNotIn("could not be checked", md)


if __name__ == "__main__":
    unittest.main()
