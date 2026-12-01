"""Базовый класс проверки. Чтобы добавить новую проверку - унаследуйтесь от него."""
from __future__ import annotations

from ..models import Finding, Page


class BaseCheck:
    id: str = ""     # короткий код, например "HDR"
    name: str = ""   # человекочитаемое название

    def run_page(self, page: Page) -> list[Finding]:
        """Вызывается для КАЖДОЙ страницы. Для проверок по ответу страницы."""
        return []

    def run_site(self, base_url: str, session) -> list[Finding]:
        """Вызывается ОДИН раз на сайт. Для проверок вида "есть ли файл /.env"."""
        return []
