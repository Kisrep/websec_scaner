import unittest

from scanner.crawler import Crawler
from scanner.engine import run_scan

from .helpers import LocalSite, local_session

INDEX = """<html><body>
<a href="/a">A</a> <a href="https://other.example/x">external</a>
<a href="#top">anchor</a> <a href="/file.pdf">pdf</a>
</body></html>"""

PAGE_A = """<html><body>
<form action="/search" method="get"><input name="q"><textarea name="comment"></textarea>
<input type="submit"></form>
<a href="/">back</a>
</body></html>"""


def site_routes():
    return {
        "/": (200, [("Set-Cookie", "sid=abc; Path=/")], INDEX),
        "/a": (200, [], PAGE_A),
        "/file.pdf": (200, [("Content-Type", "application/pdf")], "not html"),
    }


class CrawlerTests(unittest.TestCase):
    def test_crawl_collects_pages_links_and_forms(self):
        with LocalSite(site_routes()) as site:
            pages = Crawler(local_session(), delay=0).crawl(site.url + "/")
            urls = {p.url for p in pages}
            self.assertEqual(urls, {site.url + "/", site.url + "/a"})  # без внешних, pdf и якорей
            page_a = next(p for p in pages if p.url.endswith("/a"))
            self.assertEqual(len(page_a.forms), 1)
            self.assertEqual(page_a.forms[0].method, "GET")
            self.assertEqual(page_a.forms[0].fields, ["q", "comment"])

    def test_set_cookie_is_collected(self):
        with LocalSite(site_routes()) as site:
            pages = Crawler(local_session(), delay=0).crawl(site.url + "/")
            index = next(p for p in pages if p.url == site.url + "/")
            self.assertEqual(index.set_cookies, ["sid=abc; Path=/"])

    def test_max_pages_limit(self):
        with LocalSite(site_routes()) as site:
            pages = Crawler(local_session(), max_pages=1, delay=0).crawl(site.url + "/")
            self.assertEqual(len(pages), 1)


class EngineTests(unittest.TestCase):
    def test_findings_are_merged_and_sorted(self):
        with LocalSite(site_routes()) as site:
            result = run_scan(site.url + "/", session=local_session(), delay=0)
            self.assertEqual(result.pages_scanned, 2)
            csp = [f for f in result.findings if "CSP" in f.title]
            self.assertEqual(len(csp), 1)          # одна запись вместо двух
            self.assertEqual(csp[0].occurrences, 2)  # но с счётчиком страниц
            severities = [f.severity for f in result.findings]
            self.assertEqual(severities, sorted(severities, reverse=True))

    def test_broken_check_does_not_stop_scan(self):
        class Broken:
            id = "BRK"
            def run_page(self, page):
                raise RuntimeError("boom")
            def run_site(self, base_url, session):
                return []

        with LocalSite(site_routes()) as site:
            with self.assertLogs("scanner.engine", level="ERROR"):
                result = run_scan(site.url + "/", checks=[Broken()],
                                  session=local_session(), delay=0)
            self.assertEqual(result.findings, [])


if __name__ == "__main__":
    unittest.main()
