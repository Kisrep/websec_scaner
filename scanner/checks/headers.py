"""Проверка заголовков безопасности HTTP-ответа."""
from __future__ import annotations

from ..models import Finding, Page, Severity
from .base import BaseCheck


class SecurityHeadersCheck(BaseCheck):
    id = "HDR"
    name = "Заголовки безопасности"

    def _finding(self, page: Page, title: str, severity: Severity,
                 evidence: str, recommendation: str) -> Finding:
        return Finding(self.id, title, severity, page.url, evidence, recommendation)

    def run_page(self, page: Page) -> list[Finding]:
        findings: list[Finding] = []
        csp = page.header("Content-Security-Policy")

        if page.url.startswith("https://") and not page.header("Strict-Transport-Security"):
            findings.append(self._finding(
                page, "Нет заголовка Strict-Transport-Security (HSTS)", Severity.MEDIUM,
                "В ответе сервера нет заголовка Strict-Transport-Security.",
                "Добавьте заголовок: Strict-Transport-Security: max-age=31536000; includeSubDomains. "
                "Он заставляет браузер всегда открывать сайт по защищённому соединению.",
            ))

        if not csp:
            findings.append(self._finding(
                page, "Нет заголовка Content-Security-Policy (CSP)", Severity.MEDIUM,
                "В ответе сервера нет заголовка Content-Security-Policy.",
                "Добавьте политику CSP, например: Content-Security-Policy: default-src 'self'. "
                "Она ограничивает, откуда браузер может загружать скрипты, и затрудняет XSS-атаки.",
            ))

        has_frame_protection = page.header("X-Frame-Options") or (csp and "frame-ancestors" in csp.lower())
        if not has_frame_protection:
            findings.append(self._finding(
                page, "Нет защиты от встраивания сайта в чужую страницу (clickjacking)", Severity.MEDIUM,
                "Нет заголовка X-Frame-Options и нет директивы frame-ancestors в CSP.",
                "Добавьте заголовок X-Frame-Options: DENY (или SAMEORIGIN), "
                "чтобы злоумышленник не мог подсунуть пользователю ваш сайт внутри своей страницы.",
            ))

        if (page.header("X-Content-Type-Options") or "").lower() != "nosniff":
            findings.append(self._finding(
                page, "Нет заголовка X-Content-Type-Options", Severity.LOW,
                "Заголовок X-Content-Type-Options отсутствует или не равен nosniff.",
                "Добавьте заголовок X-Content-Type-Options: nosniff - браузер перестанет "
                "угадывать тип файлов и выполнять их не так, как задумано.",
            ))

        if not page.header("Referrer-Policy"):
            findings.append(self._finding(
                page, "Нет заголовка Referrer-Policy", Severity.INFO,
                "В ответе сервера нет заголовка Referrer-Policy.",
                "Добавьте Referrer-Policy: strict-origin-when-cross-origin, "
                "чтобы адреса ваших внутренних страниц не утекали на сторонние сайты.",
            ))
        return findings
