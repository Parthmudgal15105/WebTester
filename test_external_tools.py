import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scanners.external_tools as external_tools


class ExternalToolsScannerTests(unittest.TestCase):
    def test_inventory_mode_does_not_run_tools(self):
        findings = external_tools.scan_external_tools(
            "https://example.com",
            {"run_tools": False, "include_tools": ["nmap", "whatweb"]},
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "External security tool capability inventory")
        self.assertIn("skipped_or_manual", findings[0].evidence)

    def test_passive_profile_skips_active_tool(self):
        findings = external_tools.scan_external_tools(
            "https://example.com",
            {"run_tools": True, "profile": "passive", "include_tools": ["nmap"]},
        )

        self.assertTrue(any(f.title == "External tool skipped by profile: nmap" for f in findings))

    def test_nmap_output_creates_inventory_finding(self):
        def fake_run(command, timeout):
            return {
                "returncode": 0,
                "stdout": "80/tcp open http nginx\n443/tcp open https nginx\n",
                "stderr": "",
                "timed_out": False,
            }

        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "run_tools": True,
                "profile": "active",
                "include_tools": ["nmap"],
                "output_dir": str(Path(tmp) / "artifacts"),
            }
            with patch.object(external_tools, "_tool_available", return_value=True):
                with patch.object(external_tools, "_run_tool", side_effect=fake_run):
                    findings = external_tools.scan_external_tools("https://example.com", cfg)

        self.assertTrue(any(f.title == "External tool completed: nmap" for f in findings))
        self.assertTrue(any(f.title == "Open services observed by external nmap check" for f in findings))


if __name__ == "__main__":
    unittest.main()
