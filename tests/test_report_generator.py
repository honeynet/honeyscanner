import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from honeyscanner.report_generator import ReportGenerator


class CountAllCves(unittest.TestCase):
    def make_generator(self, folder):
        honeypot = SimpleNamespace(name="cowrie", version="1", ip="127.0.0.1", ports={22})
        generator = ReportGenerator(honeypot)
        generator.parent_path = Path(folder)
        return generator

    def test_ignores_blank_lines_and_duplicates(self):
        with tempfile.TemporaryDirectory() as folder:
            results = Path(folder) / "results"
            results.mkdir()
            (results / "all_cves.txt").write_text("CVE-1\n\nCVE-2\nCVE-1")
            self.assertEqual(self.make_generator(folder).count_all_cves(), 2)

    def test_missing_file_is_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(self.make_generator(folder).count_all_cves(), 0)


if __name__ == "__main__":
    unittest.main()
