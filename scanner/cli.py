"""Консольный запуск:  python -m scanner scan http://localhost:8080"""
from __future__ import annotations

import argparse
import json
import logging
from urllib.parse import urlparse

from .crawler import make_session
from .engine import ScanResult, run_scan
from .verify import new_token, verify_ownership, verify_url


def _to_dict(result: ScanResult) -> dict:
    return {
        "target": result.target,
        "pages_scanned": result.pages_scanned,
        "duration_s": round(result.duration, 2),
        "findings": [
            {
                "check_id": f.check_id,
                "title": f.title,
                "severity": f.severity.name,
                "severity_label": f.severity.label,
                "url": f.url,
                "evidence": f.evidence,
                "recommendation": f.recommendation,
                "occurrences": f.occurrences,
            }
            for f in result.findings
        ],
    }


def _print_result(result: ScanResult) -> None:
    print(f"\nЦель: {result.target}")
    print(f"Страниц просканировано: {result.pages_scanned}, время: {result.duration:.1f} с")
    print(f"Найдено проблем: {len(result.findings)}\n")
    for f in result.findings:
        print(f"[{f.severity.label}] {f.title}  (страниц: {f.occurrences})")
        print(f"    Пример: {f.url}")
        print(f"    Что делать: {f.recommendation}\n")


def cmd_scan(args) -> int:
    parts = urlparse(args.url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        print("Адрес должен начинаться с http:// или https://")
        return 2

    session = make_session(args.cookie)
    if not verify_ownership(args.url, args.token, session=session):
        print("Не удалось подтвердить, что сайт принадлежит вам.")
        print("Сканируйте только свои сайты или учебные стенды.")
        print("1) Получите токен:  python -m scanner new-token")
        print(f"2) Создайте файл {verify_url(args.url)} с этим токеном внутри")
        print("3) Запустите скан снова с параметром --token <токен>")
        return 2

    result = run_scan(args.url, max_pages=args.max_pages, session=session)
    _print_result(result)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(_to_dict(result), fh, ensure_ascii=False, indent=2)
        print(f"Результат сохранён в {args.json}")
    return 0


def cmd_new_token(_args) -> int:
    print(new_token())
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="websec", description="Учебный сканер уязвимостей веб-сайтов")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="просканировать сайт")
    scan.add_argument("url")
    scan.add_argument("--token", help="токен подтверждения владения сайтом")
    scan.add_argument("--cookie", help='cookie для авторизованного скана, например "PHPSESSID=abc; security=low"')
    scan.add_argument("--max-pages", type=int, default=30)
    scan.add_argument("--json", help="сохранить результат в JSON-файл")
    scan.set_defaults(func=cmd_scan)

    token = sub.add_parser("new-token", help="сгенерировать токен для подтверждения владения")
    token.set_defaults(func=cmd_new_token)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    return args.func(args)
