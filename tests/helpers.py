"""Помощники для тестов: крошечный локальный сайт, чтобы не ходить в интернет."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from scanner.crawler import make_session


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        route = self.server.routes.get(self.path)
        if route is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        status, headers, body = route
        data = body.encode("utf-8")
        self.send_response(status)
        names = {name.lower() for name, _ in headers}
        if "content-type" not in names:
            self.send_header("Content-Type", "text/html; charset=utf-8")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):  # тишина в консоли
        pass


class LocalSite:
    """with LocalSite({"/": (200, [], "<html>...")}) as site: site.url -> http://127.0.0.1:PORT"""

    def __init__(self, routes):
        self.routes = routes

    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.routes = self.routes
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def local_session():
    session = make_session()
    session.trust_env = False  # не использовать системные прокси для localhost
    return session
