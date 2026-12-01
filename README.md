# WebSec Scanner (учебный проект)

Сканер базовой защищённости веб-сайтов для малого бизнеса и веб-студий: находит типовые проблемы
(заголовки безопасности, cookie, открытые файлы, XSS, SQLi, CSRF) и объясняет их простым языком.

> **Важно.** Сканируйте только свои сайты и учебные стенды (DVWA, Juice Shop). Проверка чужих сайтов
> без разрешения может нарушать закон. Поэтому сканер требует подтверждения владения сайтом
> (файл `/.well-known/websec-verify.txt` с токеном). Локальные адреса (`localhost`, `127.0.0.1`) разрешены без него.

## Быстрый старт

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows;  на Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt

python -m unittest discover -s tests -t . -v      # запустить тесты

docker compose up -d                                # поднять учебные стенды
python -m scanner scan http://localhost:3000        # Juice Shop
python -m scanner scan http://localhost:8080 --json result.json
```

Для DVWA сначала откройте http://localhost:8080/setup.php и нажмите «Create / Reset Database», затем войдите
(admin / password). Чтобы сканер видел страницы за логином, возьмите cookie из браузера (DevTools -> Application -> Cookies):

```bash
python -m scanner scan http://localhost:8080 --cookie "PHPSESSID=...; security=low"
```

Свой сайт: `python -m scanner new-token`, положить токен в файл `/.well-known/websec-verify.txt`
на сайте, затем `python -m scanner scan https://ваш-сайт --token <токен>`.

## Как устроено

```
Краулер (crawler.py) -> страницы, ссылки, формы
        |
Движок (engine.py) -> запускает все проверки, склеивает одинаковые находки, сортирует по риску
        |
Проверки (checks/*.py) -> каждая возвращает список Finding
        |
CLI (cli.py)  ->  позже: база данных, веб-панель, PDF-отчёт
```

Все модули обмениваются структурами из `scanner/models.py`: `Page`, `Form`, `Finding`, `Severity`.

## Как добавить свою проверку

1. Создайте файл `scanner/checks/my_check.py`:

```python
from ..models import Finding, Page, Severity
from .base import BaseCheck


class ServerBannerCheck(BaseCheck):
    id = "BNR"
    name = "Раскрытие версии сервера"

    def run_page(self, page: Page) -> list[Finding]:
        server = page.header("Server") or ""
        if any(ch.isdigit() for ch in server):
            return [Finding(
                check_id=self.id,
                title="Сервер сообщает свою версию",
                severity=Severity.LOW,
                url=page.url,
                evidence=f"Заголовок Server: {server}",
                recommendation="Скройте версию в настройках веб-сервера: так злоумышленнику сложнее подобрать эксплойт.",
            )]
        return []
```

2. Добавьте `ServerBannerCheck()` в список в `scanner/checks/__init__.py`.
3. Напишите тест в `tests/` (посмотрите `tests/test_checks.py`).
4. Для проверок вида «есть ли на сайте файл `/.env`» переопределяйте `run_site(base_url, session)`.

Правила для проверок: только безопасные, неразрушающие запросы; у каждой находки есть понятная рекомендация;
на каждую проверку - минимум один тест.

## Работа в Git

Ветка `main` всегда рабочая. Каждая задача - отдельная ветка (`feature/banner-check`), потом Pull Request,
который смотрит хотя бы один человек из команды. Перед PR запускайте тесты.
