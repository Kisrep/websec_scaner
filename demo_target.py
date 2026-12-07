from __future__ import annotations

from flask import Flask, make_response, request

app = Flask(__name__)


@app.route("/")
def index():
    q = request.args.get("q", "")
    html = f"""
    <!doctype html>
    <html lang="ru">
    <head>
      <meta charset="utf-8">
      <title>Супер-защищённый банк (нет)</title>
      <style>
        body {{ font-family: system-ui, sans-serif; max-width: 720px; margin: 40px auto; text-align: center; background: #fff8f0; }}
        .box {{ background: #fff; padding: 24px; border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.1); }}
        input {{ padding: 8px 12px; border: 1px solid #ccc; border-radius: 6px; }}
        button {{ padding: 8px 16px; background: #e63946; color: #fff; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; }}
      </style>
    </head>
    <body>
      <div class="box">
        <h1>Добро пожаловать на наш 100% безопасный сайт!</h1>
        
        <!-- Встроенная мем-иллюстрация "Всё нормально, сайт в огне" -->
        <svg width="260" height="170" viewBox="0 0 260 170" xmlns="http://w3.org">
          <rect width="260" height="170" rx="12" fill="#ffe5d9"/>
          <!-- Огонь на фоне -->
          <path d="M20 170 Q35 90 50 130 Q70 70 90 135 Q110 80 130 170 Z" fill="#ff6b35"/>
          <path d="M140 170 Q160 75 180 130 Q200 65 220 130 Q235 95 245 170 Z" fill="#f77f00"/>
          <!-- Стол и кружка -->
          <rect x="65" y="135" width="130" height="35" fill="#8d5524"/>
          <rect x="155" y="115" width="18" height="20" rx="3" fill="#ffffff" stroke="#333" stroke-width="2"/>
          <!-- Пёс в шляпе -->
          <circle cx="115" cy="105" r="24" fill="#d4a373" stroke="#333" stroke-width="2"/>
          <ellipse cx="93" cy="108" rx="7" ry="14" fill="#a98467" stroke="#333" stroke-width="2"/>
          <ellipse cx="137" cy="108" rx="7" ry="14" fill="#a98467" stroke="#333" stroke-width="2"/>
          <circle cx="108" cy="100" r="4" fill="#fff" stroke="#333" stroke-width="1.5"/>
          <circle cx="109" cy="100" r="1.5" fill="#000"/>
          <circle cx="122" cy="100" r="4" fill="#fff" stroke="#333" stroke-width="1.5"/>
          <circle cx="123" cy="100" r="1.5" fill="#000"/>
          <ellipse cx="115" cy="110" rx="5" ry="3.5" fill="#222"/>
          <path d="M108 118 Q115 123 122 118" fill="none" stroke="#333" stroke-width="2" stroke-linecap="round"/>
          <!-- Шляпа -->
          <ellipse cx="115" cy="82" rx="22" ry="5" fill="#333"/>
          <rect x="103" y="68" width="24" height="14" rx="3" fill="#444"/>
          <!-- Облачко с текстом -->
          <rect x="148" y="25" width="98" height="32" rx="8" fill="#fff" stroke="#333" stroke-width="2"/>
          <text x="197" y="45" font-family="sans-serif" font-size="13" font-weight="bold" text-anchor="middle" fill="#222">This is fine 🔥</text>
        </svg>

        <p style="color: #666;">Пароли в .env? Без CSRF? Без заголовков? Всё под контролем!</p>
        <p>Результат поиска: <strong>{q}</strong></p>

        <form method="GET" action="/">
          <input type="text" name="q" placeholder="Поискать уязвимость...">
          <button type="submit">Найти</button>
        </form>
        <hr style="margin: 20px 0; border: 0; border-top: 1px solid #eee;">
        <form method="POST" action="/transfer">
          <input type="text" name="amount" value="1000000">
          <button type="submit">Перевести 1 000 000 ₽ (без CSRF)</button>
        </form>
      </div>
    </body>
    </html>
    """
    resp = make_response(html)
    resp.headers["Server"] = "Apache/2.4.49 (Unix)"
    resp.headers["X-Powered-By"] = "PHP/7.4.3"
    resp.headers["Access-Control-Allow-Origin"] = "*" 
    resp.set_cookie("session_id", "secret_user_token_123")
    return resp


@app.route("/.env")
def env_file():
    return "DB_PASSWORD=super_secret_password\nSECRET_KEY=12345\n", 200


@app.route("/.git/HEAD")
def git_head():
    return "ref: refs/heads/main\n", 200


if __name__ == "__main__":
    app.run(port=8080)
