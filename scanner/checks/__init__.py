"""Реестр проверок. Новую проверку нужно добавить в get_all_checks()."""
from .banner import BannerCheck
from .base import BaseCheck
from .cookies import CookieFlagsCheck
from .cors import CorsCheck
from .csrf import CsrfCheck
from .exposed_files import ExposedFilesCheck
from .headers import SecurityHeadersCheck
from .https import HttpsCheck
from .xss import ReflectedXssCheck

def get_all_checks() -> list[BaseCheck]:
    return [
        SecurityHeadersCheck(),
        CookieFlagsCheck(),
        BannerCheck(),
        ExposedFilesCheck(),
        CsrfCheck(),
        ReflectedXssCheck(),
        CorsCheck(),
        HttpsCheck(),
    ]
