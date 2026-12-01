import unittest

from scanner.checks.cookies import CookieFlagsCheck, parse_set_cookie
from scanner.checks.headers import SecurityHeadersCheck
from scanner.models import Page, Severity

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def titles(findings):
    return " | ".join(f.title for f in findings)


class SecurityHeadersTests(unittest.TestCase):
    def test_all_missing_on_https(self):
        findings = SecurityHeadersCheck().run_page(Page(url="https://example.test/"))
        text = titles(findings)
        for expected in ("HSTS", "CSP", "clickjacking", "X-Content-Type-Options", "Referrer-Policy"):
            self.assertIn(expected, text)

    def test_hsts_not_required_on_plain_http(self):
        findings = SecurityHeadersCheck().run_page(Page(url="http://example.test/"))
        self.assertNotIn("HSTS", titles(findings))

    def test_good_headers_give_no_findings(self):
        page = Page(url="https://example.test/", headers=GOOD_HEADERS)
        self.assertEqual(SecurityHeadersCheck().run_page(page), [])

    def test_header_names_are_case_insensitive(self):
        headers = {k.lower(): v for k, v in GOOD_HEADERS.items()}
        page = Page(url="https://example.test/", headers=headers)
        self.assertEqual(SecurityHeadersCheck().run_page(page), [])

    def test_frame_ancestors_in_csp_counts_as_protection(self):
        headers = dict(GOOD_HEADERS)
        del headers["X-Frame-Options"]
        headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        page = Page(url="https://example.test/", headers=headers)
        self.assertNotIn("clickjacking", titles(SecurityHeadersCheck().run_page(page)))


class CookieTests(unittest.TestCase):
    def test_parse_set_cookie(self):
        name, attrs = parse_set_cookie("sid=abc; Path=/; HttpOnly; SameSite=Lax")
        self.assertEqual(name, "sid")
        self.assertIn("httponly", attrs)
        self.assertEqual(attrs["samesite"], "Lax")

    def test_cookie_without_flags(self):
        page = Page(url="https://example.test/", set_cookies=["sessionid=abc; Path=/"])
        findings = CookieFlagsCheck().run_page(page)
        text = titles(findings)
        self.assertIn("HttpOnly", text)
        self.assertIn("Secure", text)
        self.assertIn("SameSite", text)
        # cookie с "session" в имени считается важнее
        http_only = next(f for f in findings if "HttpOnly" in f.title)
        self.assertEqual(http_only.severity, Severity.MEDIUM)

    def test_secure_not_required_on_http(self):
        page = Page(url="http://example.test/", set_cookies=["sid=abc; HttpOnly; SameSite=Lax"])
        self.assertEqual(CookieFlagsCheck().run_page(page), [])

    def test_good_cookie(self):
        page = Page(url="https://example.test/",
                    set_cookies=["sid=abc; Secure; HttpOnly; SameSite=Strict"])
        self.assertEqual(CookieFlagsCheck().run_page(page), [])


if __name__ == "__main__":
    unittest.main()
