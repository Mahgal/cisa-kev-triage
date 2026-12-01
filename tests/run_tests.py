#!/usr/bin/env python3
"""Tests for cisa_kev_triage. Run: python3 tests/run_tests.py

Covers: exposed match, patched match, unknown product, malformed CSV
rows, version boundary (exactly the fixed version counts as patched),
and empty inventory. Exits 0 only when every test passes.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cisa_kev_triage as triage  # noqa: E402

DATA = triage.load_data()
FAMILIES = DATA["families"]


def verdict_for(product, version):
    rows, _ = triage.evaluate_rows([(product, version)], FAMILIES)
    return rows[0]


def run_cli(csv_text):
    with tempfile.NamedTemporaryFile(
        "w", suffix=".csv", delete=False, encoding="utf-8"
    ) as fh:
        fh.write(csv_text)
        path = fh.name
    try:
        return subprocess.run(
            [sys.executable, str(ROOT / "cisa_kev_triage.py"), path],
            capture_output=True,
            text=True,
        )
    finally:
        Path(path).unlink(missing_ok=True)


class TestVerdicts(unittest.TestCase):
    def test_exposed_match_mitel(self):
        row = verdict_for("Mitel MiCollab", "10.2")
        self.assertEqual(row["verdict"], "EXPOSED")
        self.assertEqual(len(row["cves"]), 5)
        self.assertEqual(row["deadline"], "2026-11-28")

    def test_exposed_match_xen_xo_server_numbering(self):
        row = verdict_for("Xen Orchestra", "5.213.0")
        self.assertEqual(row["verdict"], "EXPOSED")
        self.assertEqual(row["cves"][0]["id"], "CVE-2026-133469")

    def test_patched_match_juniper(self):
        row = verdict_for("HPE Juniper Session Smart Conductor", "7.1.7")
        self.assertEqual(row["verdict"], "PATCHED")

    def test_unknown_product(self):
        row = verdict_for("Acme Example Server", "1.0")
        self.assertEqual(row["verdict"], "NOT IN BATCH")

    def test_version_boundary_exactly_fixed_is_patched(self):
        cases = [
            ("Danfoss AK-SM 800A", "4.2"),
            ("Juniper Session Smart Router", "7.0.5"),
            ("Juniper Session Smart Router", "7.2.3"),
            ("Mitel MiCollab", "10.3.0.18"),
            ("Xen Orchestra", "5.213.1"),
            ("Xen Orchestra", "6.10.1"),
            ("Xen Orchestra", "6.9.2"),
        ]
        for product, version in cases:
            with self.subTest(product=product, version=version):
                self.assertEqual(
                    verdict_for(product, version)["verdict"], "PATCHED"
                )

    def test_version_just_below_boundary_is_exposed(self):
        cases = [
            ("Danfoss AK-SM 800A", "4.1"),
            ("Juniper Session Smart Router", "7.1.6"),
            ("Mitel MiCollab", "10.3.0.17"),
            ("Xen Orchestra", "6.9.1"),
        ]
        for product, version in cases:
            with self.subTest(product=product, version=version):
                self.assertEqual(
                    verdict_for(product, version)["verdict"], "EXPOSED"
                )

    def test_danfoss_partial_fix_still_exposed_to_later_cve(self):
        row = verdict_for("Danfoss AK-SM 800A", "3.5")
        self.assertEqual(row["verdict"], "EXPOSED")
        self.assertEqual([c["id"] for c in row["cves"]], ["CVE-2025-41450"])
        self.assertEqual(row["deadline"], "2026-12-09")

    def test_case_insensitive_and_whitespace_tolerated(self):
        row = verdict_for("  mitel   MICOLLAB ", " 10.2 ")
        self.assertEqual(row["verdict"], "EXPOSED")

    def test_leading_v_version_is_parsed(self):
        self.assertEqual(
            verdict_for("HPE Juniper Session Smart Conductor", "v7.1.7")["verdict"],
            "PATCHED",
        )

    def test_juniper_below_lowest_branch_is_exposed(self):
        self.assertEqual(
            verdict_for("Juniper Session Smart Router", "6.9.9")["verdict"],
            "EXPOSED",
        )

    def test_duplicate_rows_are_counted_per_row(self):
        _, summary = triage.evaluate_rows(
            [("Mitel MiCollab", "10.2"), ("Mitel MiCollab", "10.2")], FAMILIES
        )
        self.assertEqual(summary["EXPOSED"], 2)


class TestCsvHandling(unittest.TestCase):
    def test_malformed_rows_become_errors_not_crashes(self):
        rows, summary = triage.evaluate_rows(
            [
                ("Mitel MiCollab", ""),  # missing version
                ("", "1.0"),  # missing product
                ("Mitel MiCollab", "not-a-version"),  # unparseable
                ("Mitel MiCollab", "10.3.0.18"),  # good row still works
            ],
            FAMILIES,
        )
        self.assertEqual(summary["ERROR"], 3)
        self.assertEqual(rows[3]["verdict"], "PATCHED")

    def test_malformed_csv_exits_2(self):
        result = run_cli("product,version\nMitel MiCollab,\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stdout)

    def test_missing_header_exits_2(self):
        result = run_cli("name,build\nMitel MiCollab,10.2\n")
        self.assertEqual(result.returncode, 2)

    def test_empty_inventory_exits_0(self):
        result = run_cli("product,version\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("0 EXPOSED", result.stdout)
        self.assertIn("(0 rows)", result.stdout)

    def test_extra_columns_and_column_order_tolerated(self):
        result = run_cli(
            "owner,Version,Product,notes\n"
            "team-a,10.2,Mitel MiCollab,lab\n"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("EXPOSED", result.stdout)

    def test_exposed_inventory_exits_1_and_clean_exits_0(self):
        exposed = run_cli("product,version\nMitel MiCollab,10.2\n")
        self.assertEqual(exposed.returncode, 1)
        clean = run_cli("product,version\nMitel MiCollab,10.3.0.18\n")
        self.assertEqual(clean.returncode, 0)


class TestDemo(unittest.TestCase):
    def test_demo_exits_0_and_is_deterministic(self):
        outputs = []
        for _ in range(2):
            result = subprocess.run(
                [sys.executable, str(ROOT / "cisa_kev_triage.py"), "--demo"],
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0)
            outputs.append(result.stdout)
        self.assertEqual(outputs[0], outputs[1])
        text = outputs[0].decode("utf-8")
        self.assertIn("2 EXPOSED, 2 PATCHED, 1 NOT IN BATCH", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
