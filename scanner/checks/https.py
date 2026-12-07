from __future__ import annotations

from ..models import Finding, Page, Severity
from .base import BaseCheck

class HttpsCheck(BaseCheck):
    id = "TLS"
    name = "Шифрование соединения (HTTPS и HSTS)"

    def run_page(self, page: Page) -> list[Finding]:
        if page.url.startswith("http://"):
            return [
                Finding(
                    check_id=self.id,
                    title="Сайт работает по незащищённому протоколу HTTP",
                    severity=Severity.MEDIUM,
                    url=page.url,
                    evidence=f"Использован протокол http:// ({page.url})",
                    recommendation="Настройте TLS-сертификат (например, Let's Encrypt) и принудительный редирект с HTTP на HTTPS.",
                )
            ]
        if page.url.startswith("https://") and not page.header("Strict-Transport-Security"):
            return [
                Finding(
                    check_id=self.id,
                    title="Отсутствует заголовок Strict-Transport-Security (HSTS)",
                    severity=Severity.LOW,
                    url=page.url,
                    evidence="Заголовок HSTS не найден в ответе по HTTPS",
                    recommendation="Добавьте заголовок Strict-Transport-Security: max-age=31536000; includeSubDomains для защиты от подмены протокола.",
                )
            ]
        return []
