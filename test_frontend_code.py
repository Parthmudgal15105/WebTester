import tempfile
import unittest
from pathlib import Path

from scanners.frontend_code import scan_frontend_code


class FrontendCodeScannerTests(unittest.TestCase):
    def test_detects_token_storage_and_dom_sink_compound_risk(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "src" / "App.jsx"
            app.parent.mkdir()
            app.write_text(
                """
                const token = localStorage.setItem("accessToken", value);
                document.querySelector("#x").innerHTML = userInput;
                """,
                encoding="utf-8",
            )

            findings = scan_frontend_code(tmp)
            titles = {finding.title for finding in findings}

            self.assertIn("Token stored in localStorage", titles)
            self.assertIn("innerHTML assignment used", titles)
            self.assertIn("XSS impact amplification: browser token storage plus dangerous DOM sink", titles)

    def test_detects_confirmed_secret_but_skips_markdown_examples(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src" / "config.ts"
            src.parent.mkdir()
            src.write_text('export const stripe = "sk_live_dummy_test_key_not_real_12345";', encoding="utf-8")
            readme = Path(tmp) / "README.md"
            readme.write_text("example sk_live_dummy_test_key_not_real_12345", encoding="utf-8")

            findings = scan_frontend_code(tmp)
            secret_findings = [finding for finding in findings if finding.title == "Stripe live secret key exposed"]

            self.assertEqual(len(secret_findings), 1)
            self.assertEqual(secret_findings[0].status, "confirmed")
            self.assertEqual(secret_findings[0].severity, "Critical")

    def test_detects_dangerous_cors_combination(self):
        with tempfile.TemporaryDirectory() as tmp:
            server = Path(tmp) / "server.js"
            server.write_text("app.use(cors({ origin: '*', credentials: true }))", encoding="utf-8")

            findings = scan_frontend_code(tmp)

            self.assertTrue(any(f.title == "Dangerous CORS configuration in code" for f in findings))


if __name__ == "__main__":
    unittest.main()
