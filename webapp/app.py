from __future__ import annotations

from datetime import datetime
from flask import Flask, Response, render_template_string, request

from scanner.engine import run_scan
from scanner.verify import verify_ownership

app = Flask(__name__)

# Храним последний результат в памяти для быстрого скачивания отчёта
LAST_RESULT = None

HTML_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <title>WebSec Scanner — Панель управления</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 40px auto; padding: 0 20px; background: #f8f9fa; color: #212529; }
    h1 { margin-bottom: 8px; }
    .card { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 6px rgba(0,0,0,0.08); margin-bottom: 24px; }
    input[type="text"] { padding: 10px; border: 1px solid #ced4da; border-radius: 4px; font-size: 14px; }
    button, .btn { padding: 10px 20px; background: #0d6efd; color: #fff; border: none; border-radius: 4px; font-size: 14px; cursor: pointer; text-decoration: none; display: inline-block; }
    button:hover, .btn:hover { background: #0b5ed7; }
    .btn-success { background: #198754; }
    .btn-success:hover { background: #157347; }
    .error { color: #842029; background: #f8d7da; padding: 12px; border-radius: 4px; margin-top: 12px; }
    table { width: 100%; border-collapse: collapse; margin-top: 16px; background: #fff; }
    th, td { padding: 12px; border-bottom: 1px solid #dee2e6; text-align: left; vertical-align: top; }
    th { background: #f1f3f5; }
    .badge { padding: 4px 8px; border-radius: 4px; font-size: 12px; font-weight: bold; color: #fff; }
    .sev-4 { background: #dc3545; }
    .sev-3 { background: #fd7e14; }
    .sev-2 { background: #ffc107; color: #000; }
    .sev-1 { background: #0dcaf0; color: #000; }
    .sev-0 { background: #6c757d; }
    .header-row { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
  </style>
</head>
<body>
  <h1>WebSec Scanner</h1>
  <p>Проверка базовой защищённости веб-приложений</p>

  {% if not is_report %}
  <div class="card">
    <form method="post">
      <div style="display: flex; gap: 10px; flex-wrap: wrap;">
        <input type="text" name="url" placeholder="http://localhost:8080" value="{{ url }}" style="flex: 2; min-width: 250px;" required>
        <input type="text" name="token" placeholder="Токен (для внешних сайтов)" value="{{ token }}" style="flex: 1; min-width: 180px;">
        <button type="submit">Сканировать</button>
      </div>
    </form>
    {% if error %}
      <div class="error">{{ error }}</div>
    {% endif %}
  </div>
  {% endif %}

  {% if result %}
  <div class="card">
    <div class="header-row">
      <div>
        <h2 style="margin: 0;">Отчёт по безопасности: {{ result.target }}</h2>
        {% if report_date %}<small style="color:#6c757d;">Сформирован: {{ report_date }}</small>{% endif %}
      </div>
      {% if not is_report %}
        <a href="/download-report" class="btn btn-success">Скачать HTML-отчёт</a>
      {% endif %}
    </div>
    <p>Просканировано страниц: <strong>{{ result.pages_scanned }}</strong> | Найдено проблем: <strong>{{ result.findings|length }}</strong> | Время: <strong>{{ "%.2f"|format(result.duration) }} сек</strong></p>

    {% if result.findings %}
    <table>
      <thead>
        <tr>
          <th>Риск</th>
          <th>Код</th>
          <th>Проблема</th>
          <th>Доказательство и рекомендация</th>
        </tr>
      </thead>
      <tbody>
        {% for f in result.findings %}
        <tr>
          <td><span class="badge sev-{{ f.severity.value }}">{{ f.severity.label }}</span></td>
          <td><strong>{{ f.check_id }}</strong></td>
          <td>{{ f.title }}<br><small style="color:#6c757d;">{{ f.url }} (встречено: {{ f.occurrences }})</small></td>
          <td>
            <div><strong>Детали:</strong> <code>{{ f.evidence }}</code></div>
            <div style="margin-top:6px;"><strong>Что делать:</strong> {{ f.recommendation }}</div>
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
    {% else %}
      <p>Уязвимостей не обнаружено!</p>
    {% endif %}
  </div>
  {% endif %}
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def index():
    global LAST_RESULT
    url = ""
    token = ""
    error = None
    result = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        token = request.form.get("token", "").strip()
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        if not verify_ownership(url, token or None):
            error = "Не удалось подтвердить владение сайтом. Для внешних адресов нужен файл /.well-known/websec-verify.txt с токеном."
        else:
            result = run_scan(url, max_pages=15)
            LAST_RESULT = result

    return render_template_string(
        HTML_TEMPLATE, url=url, token=token, error=error, result=result, is_report=False, report_date=None
    )


@app.route("/download-report")
def download_report():
    if LAST_RESULT is None:
        return "Сначала выполните сканирование.", 400

    now = datetime.now().strftime("%d.%m.%Y %H:%M")
    rendered = render_template_string(
        HTML_TEMPLATE, url="", token="", error=None, result=LAST_RESULT, is_report=True, report_date=now
    )
    return Response(
        rendered,
        mimetype="text/html",
        headers={"Content-Disposition": "attachment; filename=websec_report.html"},
    )


if __name__ == "__main__":
    app.run(debug=True, port=5000)
