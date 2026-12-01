from __future__ import annotations

from ..models import Finding, Page, Severity
from .base import BaseCheck


class BannerCheck(BaseCheck):
    id = "BNR"
    name = "Раскрытие версий ПО в заголовках"

    HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator")

    def run_page(self, page: Page) -> list[Finding]:
        findings: list[Finding] = []
        for header_name in self.HEADERS:
            val = page.header(header_name)
            if val and any(ch.isdigit() for ch in val):
                findings.append(
                    Finding(
                        check_id=self.id,
                        title=f"Заголовок {header_name} раскрывает версию ПО",
                        severity=Severity.LOW,
                        url=page.url,
                        evidence=f"{header_name}: {val}",
                        recommendation="Отключите передачу номеров версий в настройках веб-сервера или фреймворка.",
                    )
                )
        return findings
