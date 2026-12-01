from __future__ import annotations

from urllib.parse import urljoin

from ..models import Finding, Severity
from .base import BaseCheck


class ExposedFilesCheck(BaseCheck):
    id = "EXP"
    name = "Открытые служебные файлы и директории"

    TARGETS = [
        ("/.git/HEAD", "ref:", "Открыт репозиторий Git (/.git/HEAD)", Severity.HIGH),
        ("/.env", "=", "Открыт файл конфигурации окружения (/.env)", Severity.CRITICAL),
        ("/phpinfo.php", "PHP Version", "Открыта страница диагностики phpinfo()", Severity.MEDIUM),
        ("/robots.txt", "User-agent", "Доступен файл robots.txt (проверьте скрытые пути)", Severity.INFO),
    ]

    def run_site(self, base_url: str, session) -> list[Finding]:
        findings: list[Finding] = []
        for path, signature, title, severity in self.TARGETS:
            target_url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = session.get(target_url, timeout=5, allow_redirects=False)
                if resp.status_code == 200 and signature in resp.text:
                    findings.append(
                        Finding(
                            check_id=self.id,
                            title=title,
                            severity=severity,
                            url=target_url,
                            evidence=f"HTTP 200, найдена сигнатура '{signature}'",
                            recommendation=f"Закройте публичный доступ к {path} в конфигурации веб-сервера.",
                        )
                    )
            except Exception:
                continue
        return findings
