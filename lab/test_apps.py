"""Deliberately misconfigured and hardened local Flask/Werkzeug lab apps."""

from __future__ import annotations

import argparse
import ssl
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from flask import Flask, Response, make_response, redirect, request
from werkzeug.serving import BaseWSGIServer, WSGIRequestHandler, make_server

from lab.cert_gen import generate_lab_certificate


class HardenedRequestHandler(WSGIRequestHandler):
    """Suppress Werkzeug/Python version banner to model a hardened server."""

    def version_string(self) -> str:
        return "hardened-lab"


def create_misconfigured_http_app() -> Flask:
    """Create an intentionally misconfigured HTTP Flask application."""
    app = Flask("misconfigured_http_lab")

    @app.route("/", methods=["GET", "OPTIONS", "TRACE"])
    def index() -> Response:
        if request.method == "TRACE":
            return Response(
                f"TRACE {request.path} HTTP/1.1\r\nHost: {request.host}\r\n",
                status=200,
                mimetype="message/http",
            )
        resp = make_response("<h1>Misconfigured Lab App</h1>", 200)
        resp.headers["X-Powered-By"] = "Flask-Lab/1.0"
        resp.headers["Allow"] = "GET, POST, OPTIONS, TRACE, DELETE"
        resp.headers.add("Set-Cookie", "session_id=insecure-session-val; Path=/")
        resp.headers.add("Set-Cookie", "prefs=dark; Path=/; SameSite=None")
        return resp

    @app.route("/redirect-external")
    def redirect_external() -> Response:
        return redirect("https://example.com/", code=302)

    @app.errorhandler(404)
    def verbose_404(_err: Exception) -> Response:
        body = (
            "Traceback (most recent call last):\n"
            '  File "/opt/lab/app.py", line 42, in dispatch\n'
            "    raise KeyError('missing_route')\n"
            "Werkzeug Debugger - internal error view\n"
        )
        return Response(body, status=404, mimetype="text/plain")

    return app


def create_misconfigured_https_app() -> Flask:
    """Create an HTTPS app with weak HSTS, permissive CSP, and weak cookies."""
    app = Flask("misconfigured_https_lab")

    @app.route("/", methods=["GET", "OPTIONS"])
    def index() -> Response:
        resp = make_response("<h1>Weak TLS & Header Lab App</h1>", 200)
        resp.headers["Strict-Transport-Security"] = "max-age=60"
        resp.headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"
        resp.headers["Referrer-Policy"] = "unsafe-url"
        resp.headers.add("Set-Cookie", "auth_token=lab-jwt-123; Path=/")
        return resp

    return app


def create_hardened_https_app() -> Flask:
    """Create a hardened HTTPS app for baseline zero-false-positive verification."""
    app = Flask("hardened_https_lab")

    @app.after_request
    def strip_server_version(resp: Response) -> Response:
        resp.headers["Server"] = "hardened-lab"
        return resp

    @app.route("/", methods=["GET", "OPTIONS"])
    def index() -> Response:
        resp = make_response("<h1>Hardened Lab App</h1>", 200)
        resp.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
        # Intentionally omit X-Frame-Options to verify CSP frame-ancestors prevents FP
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "geolocation=(), camera=()"
        resp.headers.add(
            "Set-Cookie",
            "session_id=hardened-xyz; Path=/; Secure; HttpOnly; SameSite=Strict",
        )
        return resp

    @app.route("/.well-known/security.txt")
    def security_txt() -> Response:
        return Response(
            "Contact: mailto:security@localhost.localdomain\n",
            status=200,
            mimetype="text/plain",
        )

    @app.route("/robots.txt")
    def robots_txt() -> Response:
        return Response("User-agent: *\nDisallow:\n", status=200, mimetype="text/plain")

    @app.errorhandler(404)
    def clean_404(_err: Exception) -> Response:
        return Response("Not Found", status=404, mimetype="text/plain")

    return app


@dataclass
class RunningLabServer:
    """Background Werkzeug server bound to a local loopback port."""

    name: str
    scheme: str
    host: str
    port: int
    server: BaseWSGIServer
    thread: threading.Thread

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=3)


def start_lab_server(
    app: Flask,
    *,
    name: str,
    host: str = "127.0.0.1",
    port: int = 0,
    ssl_context: ssl.SSLContext | None = None,
    request_handler: type[WSGIRequestHandler] | None = None,
) -> RunningLabServer:
    """Start a Flask app in a daemon thread on loopback."""
    server = make_server(
        host,
        port,
        app,
        threaded=True,
        ssl_context=ssl_context,
        request_handler=request_handler or WSGIRequestHandler,
    )
    actual_port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scheme = "https" if ssl_context is not None else "http"
    return RunningLabServer(
        name=name,
        scheme=scheme,
        host=host,
        port=actual_port,
        server=server,
        thread=thread,
    )


def build_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def start_all_labs(
    cert_dir: Path,
    *,
    http_port: int = 0,
    weak_https_port: int = 0,
    hardened_https_port: int = 0,
) -> dict[str, RunningLabServer]:
    """Start Misconfigured HTTP, Expired/Weak HTTPS, and Hardened HTTPS labs."""
    expired_cert, expired_key = generate_lab_certificate(
        cert_dir / "expired.pem",
        cert_dir / "expired.key",
        common_name="wrong-host.lab.local",
        dns_sans=["wrong-host.lab.local"],
        days_offset_start=-60,
        days_offset_end=-5,
    )
    valid_cert, valid_key = generate_lab_certificate(
        cert_dir / "valid.pem",
        cert_dir / "valid.key",
        common_name="127.0.0.1",
        dns_sans=["localhost"],
        ip_sans=["127.0.0.1"],
        days_offset_start=-1,
        days_offset_end=365,
    )

    labs = {
        "misconfigured_http": start_lab_server(
            create_misconfigured_http_app(),
            name="misconfigured_http",
            port=http_port,
        ),
        "misconfigured_https": start_lab_server(
            create_misconfigured_https_app(),
            name="misconfigured_https",
            port=weak_https_port,
            ssl_context=build_ssl_context(expired_cert, expired_key),
        ),
        "hardened_https": start_lab_server(
            create_hardened_https_app(),
            name="hardened_https",
            port=hardened_https_port,
            ssl_context=build_ssl_context(valid_cert, valid_key),
            request_handler=HardenedRequestHandler,
        ),
    }
    return labs


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local security test lab servers.")
    parser.add_argument("--http-port", type=int, default=8081)
    parser.add_argument("--weak-https-port", type=int, default=8443)
    parser.add_argument("--hardened-https-port", type=int, default=8444)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="web_sec_lab_") as tmpdir:
        labs = start_all_labs(
            Path(tmpdir),
            http_port=args.http_port,
            weak_https_port=args.weak_https_port,
            hardened_https_port=args.hardened_https_port,
        )
        print("Local test lab servers running (Ctrl+C to stop):")
        for name, srv in labs.items():
            print(f"  - {name}: {srv.base_url}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            for srv in labs.values():
                srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
