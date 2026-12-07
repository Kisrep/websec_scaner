"""Подтверждение владения сайтом.

Сканер запускает проверку только если пользователь доказал, что сайт его:
на сайте должен лежать файл /.well-known/websec-verify.txt с выданным токеном.
Локальные адреса (учебные стенды) разрешены без подтверждения.
"""
from __future__ import annotations

import uuid
from urllib.parse import urlparse

import requests

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "owasp-juice.shop", "demo.owasp-juice.shop"}

VERIFY_PATH = "/.well-known/websec-verify.txt"


def new_token() -> str:
    return "websec-" + uuid.uuid4().hex


def is_local(url: str) -> bool:
    return urlparse(url).hostname in LOCAL_HOSTS


def verify_url(url: str) -> str:
    parts = urlparse(url)
    return f"{parts.scheme}://{parts.netloc}{VERIFY_PATH}"


def verify_ownership(url: str, token: str | None, session=None, timeout: float = 10.0) -> bool:
    if is_local(url):
        return True
    if not token:
        return False
    session = session or requests.Session()
    try:
        resp = session.get(verify_url(url), timeout=timeout, allow_redirects=False)
    except requests.RequestException:
        return False
    return resp.status_code == 200 and token in resp.text
