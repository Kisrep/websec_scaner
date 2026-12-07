from __future__ import annotations

from ..models import Finding, Page, Severity
from .base import BaseCheck

class CorsCheck(BaseCheck):
    id = "CORS"
    name = "Небезопасная настройка CORS"

    def run_page(self, page: Page) -> list[Finding]:
        origin = page.header("Access-Control-Allow-Origin")
        creds = page.header("Access-Control-Allow-Credentials")

        if origin == "*" and creds and creds.lower() == "true":
            return [
                Finding(
                    check_id=self.id,
                    title="Критически опасный CORS: разрешён доступ с любых доменов с передачей cookie",
                    severity=Severity.HIGH,
                    url=page.url,
                    evidence="Access-Control-Allow-Origin: * и Access-Control-Allow-Credentials: true",
                    recommendation="Укажите конкретный список доверенных доменов вместо символа '*' в Access-Control-Allow-Origin.",
                )
            ]
        if origin == "*":
            return [
                Finding(
                    check_id=self.id,
                    title="Публичный CORS (Access-Control-Allow-Origin: *)",
                    severity=Severity.LOW,
                    url=page.url,
                    evidence="Access-Control-Allow-Origin: *",
                    recommendation="Если API не предназначено для публичного чтения любыми сайтами, ограничьте список разрешённых источников.",
                )
            ]
        return []
