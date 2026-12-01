"""Краулер: обходит сайт в пределах одного домена, собирает страницы, ссылки и формы."""
from __future__ import annotations

import logging
import time
from collections import deque
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .models import Form, Page

log = logging.getLogger(__name__)
USER_AGENT = "WebSecScanner/0.1 (educational project)"


def make_session(cookie: str | None = None) -> requests.Session:
    """HTTP-сессия. cookie - строка вида "PHPSESSID=abc; security=low" для сайтов с авторизацией."""
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    if cookie:
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name:
                session.cookies.set(name, value)
    return session


def _set_cookie_headers(resp: requests.Response) -> list[str]:
    """Все заголовки Set-Cookie по отдельности (requests склеивает их в один)."""
    raw_headers = getattr(getattr(resp, "raw", None), "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        return list(raw_headers.getlist("Set-Cookie"))
    value = resp.headers.get("Set-Cookie")
    return [value] if value else []


class Crawler:
    def __init__(self, session: requests.Session | None = None, max_pages: int = 30,
                 timeout: float = 10.0, delay: float = 0.2):
        self.session = session or make_session()
        self.max_pages = max_pages
        self.timeout = timeout
        self.delay = delay  # пауза между запросами, чтобы не нагружать сайт

    def crawl(self, start_url: str) -> list[Page]:
        start_url = urldefrag(start_url)[0]
        host = urlparse(start_url).netloc
        queue = deque([start_url])
        seen = {start_url}
        pages: list[Page] = []

        while queue and len(pages) < self.max_pages:
            url = queue.popleft()
            page = self._fetch(url)
            if page is None or urlparse(page.url).netloc != host:
                continue
            pages.append(page)
            for link in page.links:
                if urlparse(link).netloc == host and link not in seen:
                    seen.add(link)
                    queue.append(link)
            if self.delay:
                time.sleep(self.delay)
        return pages

    def _fetch(self, url: str) -> Page | None:
        try:
            resp = self.session.get(url, timeout=self.timeout)
        except requests.RequestException as exc:
            log.warning("Не удалось открыть %s: %s", url, exc)
            return None
        if "html" not in resp.headers.get("Content-Type", "").lower():
            return None  # картинки, PDF и т.п. нам не интересны

        soup = BeautifulSoup(resp.text, "html.parser")
        links = []
        for a in soup.find_all("a", href=True):
            link = urldefrag(urljoin(resp.url, a["href"]))[0]
            if urlparse(link).scheme in ("http", "https"):
                links.append(link)

        forms = []
        for f in soup.find_all("form"):
            fields = [el["name"] for el in f.find_all(["input", "textarea", "select"])
                      if el.get("name")]
            forms.append(Form(
                action=urljoin(resp.url, f.get("action") or resp.url),
                method=(f.get("method") or "GET").upper(),
                fields=fields,
            ))

        return Page(
            url=resp.url,
            status=resp.status_code,
            headers=dict(resp.headers),
            set_cookies=_set_cookie_headers(resp),
            body=resp.text,
            forms=forms,
            links=links,
        )
