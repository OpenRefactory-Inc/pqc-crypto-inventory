"""Each finding carries the dates its standard deprecates and disallows its algorithm, and the report
lists those already past their date (issue #53)."""
import csv
import json
import os
import shutil
import tempfile
import unittest

from pqcinv.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))


class Expiry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        out = os.path.join(cls.tmp, "inventory")
        assert main(["build", os.path.join(HERE, "fixtures"), "--out", out]) == 0
        with open(os.path.join(out, "inventory.csv"), encoding="utf-8") as f:
            cls.rows = list(csv.DictReader(f))
        with open(os.path.join(out, "report.md"), encoding="utf-8") as f:
            cls.md = f.read()
        with open(os.path.join(out, "cbom.json"), encoding="utf-8") as f:
            cls.cbom = json.load(f)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def dates(self, algorithm):
        return {(r["deprecated_from"], r["disallowed_from"], r["expiry_source"])
                for r in self.rows if r["algorithm"] == algorithm}

    def test_each_algorithm_with_a_documented_date_carries_it_and_its_source(self):
        self.assertEqual(self.dates("TLS 1.0"), {("", "2021-03", "RFC 8996")})
        self.assertEqual(self.dates("RSA-2048"), {("2031-01-01", "2036-01-01", "NIST IR 8547")})
        self.assertEqual(self.dates("ECDSA with SHA-256"), {("2031-01-01", "2036-01-01", "NIST IR 8547")})
        self.assertEqual(self.dates("DH-1024"),{("", "2014-01-01", "NIST SP 800-131A Rev. 2")})
        self.assertEqual(self.dates("X25519MLKEM768"), {("", "", "")})

    def test_the_report_lists_the_algorithms_past_their_date(self):
        sec = self.md.split("## Expired algorithms")[1].split("\n## ")[0]
        self.assertIn("| legacy-printer.example.com | 8443 | protocol | TLS 1.0 | 2021-03 | RFC 8996 |", sec)
        self.assertNotIn("RSA-2048", sec)

    def test_the_cbom_algorithm_carries_its_dates(self):
        alg = next(c for c in self.cbom["components"] if c["name"] == "RSA-2048")
        props = {p["name"]: p["value"] for p in alg.get("properties", [])}
        self.assertEqual(props.get("pqcinv:disallowed-from"), "2036-01-01")
        self.assertEqual(props.get("pqcinv:expiry-source"), "NIST IR 8547")


if __name__ == "__main__":
    unittest.main()
