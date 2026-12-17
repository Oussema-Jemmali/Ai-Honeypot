"""Faux routeur HTTP (BF3). Se comporte comme un petit lighttpd :
404 pour les chemins inconnus, 405/501 pour les méthodes étranges, en-tête Date.
Ne lit aucun fichier sur le disque et n'affiche jamais ce que l'attaquant a tapé.
"""
# honeypot/services/http_service.py: fake router admin page (minimal asyncio HTTP server)
# Behaves like a small lighttpd: 404 for unknown paths, 405/501 for odd methods, Date header.
# It never reads a file from disk and never echoes attacker input back.
import asyncio
from email.utils import formatdate
from urllib.parse import parse_qs, urlsplit
from honeypot.config import CFG, DB
from honeypot.db import log_event

SVC = "http"
IDLE = CFG["limits"]["idle_timeout_seconds"]
SERVER = CFG["http"]["server_header"]
HTML = "text/html; charset=utf-8"
ALLOWED = "GET, HEAD, POST, OPTIONS"
KNOWN_BAD = {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}
LOGIN_PATHS = {"/", "/index.html", "/login", "/login.html"}
ERRORS = {400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed", 501: "Not Implemented"}
ROBOTS = "User-agent: *\nDisallow: /cgi-bin/\n"

LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>Router Administration</title>
<style>
 body{{font-family:Arial;background:#eef1f5;display:flex;justify-content:center;padding-top:80px}}
 .box{{background:#fff;padding:30px;border-radius:6px;box-shadow:0 2px 8px #0003;width:320px}}
 input{{width:100%;padding:8px;margin:6px 0 14px;box-sizing:border-box}}
 button{{width:100%;padding:10px;background:#0b5cad;color:#fff;border:0}}
 .err{{color:#c00;font-size:13px}}
</style></head><body><div class="box">
<h3>Router Administration</h3>{message}
<form method="POST" action="/login">
 <label>Username</label><input name="username">
 <label>Password</label><input name="password" type="password">
 <button type="submit">Log in</button>
</form></div></body></html>"""

# Same layout as the default error pages of lighttpd.
ERROR_PAGE = """<?xml version="1.0" encoding="iso-8859-1"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"
         "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
 <head>
  <title>{code} - {text}</title>
 </head>
 <body>
  <h1>{code} - {text}</h1>
 </body>
</html>
"""


def build_response(body, status="200 OK", ctype=HTML, extra=None, head_only=False):
    data = body.encode()
    lines = [f"HTTP/1.1 {status}", f"Content-Type: {ctype}", f"Content-Length: {len(data)}",
             "Connection: close", f"Date: {formatdate(usegmt=True)}", f"Server: {SERVER}"]
    lines += [f"{k}: {v}" for k, v in (extra or {}).items()]
    head = ("\r\n".join(lines) + "\r\n\r\n").encode()
    return head if head_only else head + data


def _error(code, extra=None):
    text = ERRORS[code]
    return f"{code} {text}", ERROR_PAGE.format(code=code, text=text), HTML, extra or {}


def route(method, target):
    """Pure routing: returns (status, body, content_type, extra_headers). No I/O."""
    try:
        path = urlsplit(target).path or "/"
    except ValueError:
        return _error(400)
    if method not in ("GET", "HEAD", "POST", "OPTIONS"):
        if method in KNOWN_BAD:
            return _error(405, {"Allow": ALLOWED})
        return _error(501)
    if method == "OPTIONS":
        return "200 OK", "", HTML, {"Allow": ALLOWED}
    if path in LOGIN_PATHS:
        if method == "POST":
            msg = '<p class="err">Invalid username or password.</p>'
            return "200 OK", LOGIN_PAGE.format(message=msg), HTML, {}
        return "200 OK", LOGIN_PAGE.format(message=""), HTML, {}
    if path == "/robots.txt" and method != "POST":
        return "200 OK", ROBOTS, "text/plain", {}
    return _error(404)


async def _read(reader, n=None):
    if n is None:
        return await asyncio.wait_for(reader.readline(), IDLE)
    return await asyncio.wait_for(reader.readexactly(n), IDLE)


async def _send(writer, payload):
    writer.write(payload)
    await writer.drain()


async def handle_http(reader, writer):
    ip, port = writer.get_extra_info("peername")[:2]
    try:
        # 1. Request line: "POST /login HTTP/1.1"
        raw = await _read(reader)
        if not raw.strip():
            return                                    # scanner connected and left
        parts = raw.decode("latin-1").split()
        if len(parts) < 3 or not parts[2].upper().startswith("HTTP/"):
            log_event(DB, ip, port, SVC, "request", f"MALFORMED {raw[:80]!r}"[:200])
            status, body, ctype, extra = _error(400)
            await _send(writer, build_response(body, status, ctype, extra))
            return
        method, target = parts[0].upper()[:16], parts[1][:200]

        # 2. Headers (max 50, so nobody can send infinite headers)
        headers = {}
        for _ in range(50):
            line = await _read(reader)
            if line in (b"\r\n", b"\n", b""):
                break
            if b":" in line:
                k, v = line.decode("latin-1").split(":", 1)
                headers[k.strip().lower()] = v.strip()

        # 3. Body (capped at 4 KB)
        try:
            length = min(int(headers.get("content-length", "0")), 4096)
        except ValueError:
            length = 0
        body = await _read(reader, length) if length else b""

        # 4. Log the request: scanners reveal themselves via path and User-Agent
        ua = headers.get("user-agent", "-")[:150]
        log_event(DB, ip, port, SVC, "request", f"{method} {target} UA={ua}")

        # 5. Credentials are only recorded for POSTs to the login paths
        try:
            path = urlsplit(target).path or "/"
        except ValueError:
            path = ""
        if method == "POST" and path in LOGIN_PATHS:
            form = parse_qs(body.decode("utf-8", errors="replace"))
            user = form.get("username", [""])[0][:100]
            pwd = form.get("password", [""])[0][:100]
            log_event(DB, ip, port, SVC, "login", f"{user}:{pwd}")

        # 6. Respond
        status, page, ctype, extra = route(method, target)
        await _send(writer, build_response(page, status, ctype, extra, head_only=(method == "HEAD")))
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
        pass
    except Exception as exc:
        log_event(DB, ip, port, SVC, "error", repr(exc))
    finally:
        writer.close()
