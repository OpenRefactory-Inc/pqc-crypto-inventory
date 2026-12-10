"""The report's tables keep every cell whole, and the post-quantum list is a table too."""
import os
import shutil
import tempfile
import unittest

from pqcinv.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))


class ReportTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.mkdtemp()
        try:
            assert main(["build", os.path.join(HERE, "fixtures"), "--out", tmp, "--trust-store", "none"]) == 0
            with open(os.path.join(tmp, "report.md")) as f:
                cls.md = f.read()
        finally:
            shutil.rmtree(tmp)

    def test_no_cell_is_cut_short(self):
        rows = [l for l in self.md.splitlines() if l.startswith("| ")]
        self.assertTrue(rows)
        self.assertEqual([l for l in rows if "... |" in l], [])

    def test_a_reason_most_rows_share_is_said_once_above_the_table(self):
        section = self.md.split("### 3. Key exchange on 256-bit curves")[1].split("\n### ")[0]
        why = "256-bit elliptic curve key exchange. Not quantum-safe"
        self.assertEqual(section.count(why), 1)
        self.assertIn("*Why, unless a row says otherwise:* " + why, section)

    def test_already_post_quantum_is_a_table(self):
        section = self.md.split("## Already post-quantum")[1].split("\n---")[0]
        lines = [l for l in section.splitlines()[1:] if l.strip()]
        self.assertEqual(lines[0], "| Asset | Port | What | Algorithm | Seen by | Notes |")
        self.assertTrue(all(l.startswith("| ") for l in lines), lines)


if __name__ == "__main__":
    unittest.main()
