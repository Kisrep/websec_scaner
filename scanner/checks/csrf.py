from __future__ import annotations

from ..models import Finding, Page, Severity
from .base import BaseCheck


class CsrfCheck(BaseCheck):
    id = "CSRF"
    name = "Отсутствие CSRF-токена в POST-формах"

    TOKEN_HINTS = ("csrf", "xsrf", "token", "authenticity", "_wpnonce")

    def run_page(self, page: Page) -> list[Finding]:
        findings: list[Finding] = []
        for form in page.forms:
            if form.method.upper() != "POST":
                continue
            has_token = any(
                any(hint in field_name.lower() for hint in self.TOKEN_HINTS)
                for field_name in form.fields
            )
            if not has_token:
                findings.append(
                    Finding(
                        check_id=self.id,
                        title="POST-форма не содержит анти-CSRF токен",
                        severity=Severity.MEDIUM,
                        url=page.url,
                        evidence=f"Форма action='{form.action}', поля: {form.fields}",
                        recommendation="Добавьте скрытое поле с уникальным одноразовым CSRF-токеном для каждой сессии.",
                    )
                )
        return findings
