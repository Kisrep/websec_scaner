"""Проверка флагов безопасности cookie (HttpOnly, Secure, SameSite)."""
from __future__ import annotations

from ..models import Finding, Page, Severity
from .base import BaseCheck

SESSION_HINTS = ("sess", "sid", "token", "auth", "jwt", "login")


def parse_set_cookie(raw: str) -> tuple[str, dict[str, str]]:
    """'sid=abc; Path=/; HttpOnly' -> ('sid', {'path': '/', 'httponly': ''})"""
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip()
    return name, attrs


class CookieFlagsCheck(BaseCheck):
    id = "CKE"
    name = "Флаги безопасности cookie"

    def run_page(self, page: Page) -> list[Finding]:
        findings: list[Finding] = []
        is_https = page.url.startswith("https://")

        for raw in page.set_cookies:
            name, attrs = parse_set_cookie(raw)
            if not name:
                continue
            looks_like_session = any(hint in name.lower() for hint in SESSION_HINTS)
            base_level = Severity.MEDIUM if looks_like_session else Severity.LOW

            if "httponly" not in attrs:
                findings.append(Finding(
                    self.id, f"Cookie «{name}» без флага HttpOnly", base_level, page.url,
                    f"Set-Cookie для «{name}» не содержит HttpOnly.",
                    "Добавьте флаг HttpOnly: тогда скрипты на странице (в том числе вредоносные) "
                    "не смогут прочитать cookie.",
                ))
            if is_https and "secure" not in attrs:
                findings.append(Finding(
                    self.id, f"Cookie «{name}» без флага Secure", base_level, page.url,
                    f"Set-Cookie для «{name}» не содержит Secure, хотя сайт работает по HTTPS.",
                    "Добавьте флаг Secure: cookie не будет отправляться по незащищённому соединению.",
                ))
            if "samesite" not in attrs:
                findings.append(Finding(
                    self.id, f"Cookie «{name}» без атрибута SameSite", Severity.LOW, page.url,
                    f"Set-Cookie для «{name}» не содержит SameSite.",
                    "Добавьте SameSite=Lax (или Strict): это снижает риск CSRF-атак.",
                ))
        return findings
