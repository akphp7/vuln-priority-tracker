import tempfile
import unittest
from pathlib import Path

from vulnwatch import ingest, store
from vulnwatch.prioritize import prioritize


def finding(asset="web", cve="CVE-2099-0001"):
    return {"asset": asset, "cve": cve, "package": "p", "installed": "1",
            "fixed_version": "2", "severity": "HIGH", "title": "t"}


class Tests(unittest.TestCase):
    def setUp(self):
        self.db = store.connect(":memory:")
        self.db.execute("INSERT INTO assets VALUES ('web','App',0)")

    def tearDown(self):
        self.db.close()

    def scan(self, day, findings, scanned=("web",), failed=()):
        store.record_scan(self.db, day, findings, set(scanned), set(failed), set(), {})

    def test_priority_rules(self):
        self.assertEqual(prioritize("LOW", True, 0, False)[0], "P1")
        self.assertEqual(prioritize("CRITICAL", False, 0, True)[0], "P1")
        self.assertEqual(prioritize("CRITICAL", False, 0, False)[0], "P2")
        self.assertEqual(prioritize("HIGH", False, 0, False)[0], "P3")
        self.assertEqual(prioritize("LOW", False, 0, False)[0], "P4")

    def test_rescan_closes_and_reopens(self):
        self.scan("2026-01-01", [finding()])
        self.scan("2026-01-02", [])
        self.assertEqual(store.open_findings(self.db, "2026-01-02"), [])
        self.scan("2026-01-03", [finding()])
        self.assertEqual(store.open_findings(self.db, "2026-01-03")[0]["reopened"], 1)

    def test_failed_or_missing_scan_does_not_close(self):
        self.scan("2026-01-01", [finding()])
        self.scan("2026-01-02", [], scanned=(), failed=("web",))
        self.scan("2026-01-03", [], scanned=())
        self.assertEqual(len(store.open_findings(self.db, "2026-01-03")), 1)

    def test_overdue_and_exception_expiry(self):
        self.scan("2026-01-01", [finding()])
        self.assertTrue(store.open_findings(self.db, "2026-06-01")[0]["overdue"])
        store.accept_risk(self.db, "web", "CVE-2099-0001", "r", "lead", "2026-06-30")
        self.assertFalse(store.open_findings(self.db, "2026-06-01")[0]["overdue"])
        self.assertTrue(store.open_findings(self.db, "2026-07-01")[0]["overdue"])

    def test_old_scan_date_rejected(self):
        self.scan("2026-01-02", [])
        with self.assertRaises(ValueError):
            self.scan("2026-01-01", [])

    def test_broken_report_is_failed(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "web.json").write_text("{oops")
            self.assertEqual(ingest.read_scan(folder), ([], set(), {"web"}))


if __name__ == "__main__":
    unittest.main()
