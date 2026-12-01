"""Базовые структуры данных сканера. Все модули обмениваются именно ими."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {
            0: "Информация",
            1: "Низкий",
            2: "Средний",
            3: "Высокий",
            4: "Критический",
        }[self.value]


@dataclass
class Finding:
    """Одна найденная проблема. Формат общий для всех проверок."""

    check_id: str          # короткий код проверки, например "HDR"
    title: str             # название проблемы (понятным языком)
    severity: Severity     # уровень риска
    url: str               # где найдено (первый адрес)
    evidence: str          # доказательство: что именно мы увидели
    recommendation: str    # что делать, без жаргона
    occurrences: int = 1   # на скольких страницах встретилось


@dataclass
class Form:
    action: str
    method: str
    fields: list[str] = field(default_factory=list)


@dataclass
class Page:
    """Страница, которую скачал краулер."""

    url: str
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)  # сырые строки Set-Cookie
    body: str = ""
    forms: list[Form] = field(default_factory=list)
    links: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        """Значение заголовка без учёта регистра букв."""
        wanted = name.lower()
        for key, value in self.headers.items():
            if key.lower() == wanted:
                return value
        return None
