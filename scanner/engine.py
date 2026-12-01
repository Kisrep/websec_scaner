"""Движок: краулер -> проверки -> объединённый и отсортированный результат."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass

from .checks import get_all_checks
from .crawler import Crawler, make_session
from .models import Finding

log = logging.getLogger(__name__)


@dataclass
class ScanResult:
    target: str
    pages_scanned: int
    findings: list[Finding]
    duration: float


def _safe(func, *args) -> list[Finding]:
    """Ошибка в одной проверке не должна ронять весь скан."""
    try:
        return func(*args)
    except Exception:  # noqa: BLE001
        log.exception("Проверка завершилась ошибкой")
        return []


def _merge(findings: list[Finding]) -> list[Finding]:
    """Одинаковые проблемы с разных страниц сливаем в одну со счётчиком."""
    merged: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.check_id, f.title)
        if key in merged:
            merged[key].occurrences += f.occurrences
        else:
            merged[key] = f
    return sorted(merged.values(), key=lambda f: (-f.severity, f.check_id, f.title))


def run_scan(start_url: str, checks=None, max_pages: int = 30, session=None,
             delay: float = 0.2) -> ScanResult:
    started = time.monotonic()
    session = session or make_session()
    checks = checks if checks is not None else get_all_checks()

    pages = Crawler(session, max_pages=max_pages, delay=delay).crawl(start_url)

    raw: list[Finding] = []
    for check in checks:
        for page in pages:
            raw += _safe(check.run_page, page)
        raw += _safe(check.run_site, start_url, session)

    return ScanResult(
        target=start_url,
        pages_scanned=len(pages),
        findings=_merge(raw),
        duration=time.monotonic() - started,
    )
