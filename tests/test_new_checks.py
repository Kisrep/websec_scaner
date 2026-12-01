from __future__ import annotations

import unittest
from unittest.mock import MagicMock

from scanner.checks.banner import BannerCheck
from scanner.checks.csrf import CsrfCheck
from scanner.checks.exposed_files import ExposedFilesCheck
from scanner.checks.xss import ReflectedXssCheck
from scanner.models import Form, Page


class TestNewChecks(unittest.TestCase):
    def test_banner_check_detects_version(self):
        page = Page(url="http://example.com", headers={"Server": "Apache/2.4.49"})
        findings = BannerCheck().run_page(page)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "BNR")

    def test_banner_check_clean_header(self):
        page = Page(url="http://example.com", headers={"Server": "nginx"})
        findings = BannerCheck().run_page(page)
        self.assertEqual(findings, [])

    def test_csrf_check_missing_token_in_post(self):
        form = Form(action="/transfer", method="POST", fields=["amount", "to_user"])
        page = Page(url="http://example.com", forms=[form])
        findings = CsrfCheck().run_page(page)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "CSRF")

    def test_csrf_check_passes_with_token(self):
        form = Form(action="/transfer", method="POST", fields=["amount", "csrf_token"])
        page = Page(url="http://example.com", forms=[form])
        findings = CsrfCheck().run_page(page)
        self.assertEqual(findings, [])

    def test_exposed_files_finds_env(self):
        session = MagicMock()

        def fake_get(url, **kwargs):
            resp = MagicMock()
            if url.endswith("/.env"):
                resp.status_code = 200
                resp.text = "DB_PASSWORD=12345"
            else:
                resp.status_code = 404
                resp.text = "Not found"
            return resp

        session.get.side_effect = fake_get
        findings = ExposedFilesCheck().run_site("http://example.com", session)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "EXP")

    def test_reflected_xss_detects_marker(self):
        session = MagicMock()
        resp = MagicMock()
        resp.text = f"<html>Результаты поиска: {ReflectedXssCheck.MARKER}</html>"
        session.get.return_value = resp

        findings = ReflectedXssCheck().run_site("http://example.com", session)
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "XSS")

if __name__ == "__main__":
    unittest.main()
