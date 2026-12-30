import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# import name -> package name in requirements.txt
EXTERNAL = {
    "boofuzz": "boofuzz",
    "colorama": "colorama",
    "github": "pygithub",
    "jinja2": "jinja2",
    "packaging": "packaging",
    "paramiko": "paramiko",
    "requests": "requests",
    "yaml": "pyyaml",
}


class Requirements(unittest.TestCase):
    def test_requirements_file_covers_external_imports(self):
        text = (ROOT / "requirements.txt").read_text().lower()
        names = {
            line.split("=")[0].split("<")[0].split(">")[0].strip()
            for line in text.splitlines()
            if line.strip() and not line.startswith("#")
        }
        for package in EXTERNAL.values():
            self.assertIn(package, names)


if __name__ == "__main__":
    unittest.main()
