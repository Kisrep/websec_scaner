from __future__ import annotations

from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from ..models import Finding, Page, Severity
from .base import BaseCheck


class ReflectedXssCheck(BaseCheck):
    id = "XSS"
    name = "Отражённый XSS (Reflected XSS)"

    MARKER = "websec<xss>probe"

    def run_page(self, page: Page) -> list[Finding]:
        return []

    def run_site(self, base_url: str, session) -> list[Finding]:
        parsed = urlparse(base_url)
        params = parse_qs(parsed.query)
        if not params:
            params = {"q": ["test"], "search": ["test"]}

        findings: list[Finding] = []
        for param_name in params:
            test_params = {k: v for k, v in params.items()}
            test_params[param_name] = self.MARKER
            test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
            try:
                resp = session.get(test_url, timeout=5)
                if self.MARKER in resp.text:
                    findings.append(
                        Finding(
                            check_id=self.id,
                            title=f"Параметр '{param_name}' отражается без экранирования (Reflected XSS)",
                            severity=Severity.HIGH,
                            url=test_url,
                            evidence=f"Маркер '{self.MARKER}' вернулся в теле ответа в неизменном виде",
                            recommendation="Экранируйте пользовательский ввод перед выводом в HTML (HTML-encoding).",
                        )
                    )
            except Exception:
                continue
        return findings
