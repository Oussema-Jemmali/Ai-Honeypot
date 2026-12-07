# honeypot/services/http_service.py: fake router admin login page (minimal asyncio HTTP server)
import asyncio
from urllib.parse import parse_qs
from honeypot.config import CFG, DB
from honeypot.db import log_event

SVC = "http"
IDLE = CFG["limits"]["idle_timeout_seconds"]
SERVER = CFG["http"]["server_header"]

# The page NEVER echoes attacker input back (prevents XSS against ourselves).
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


def build_response(body: str, status: str = "200 OK") -> bytes:
    data = body.encode()
    head = (f"HTTP/1.1 {status}\r\nServer: {SERVER}\r\n"
            f"Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n")
    return head.encode() + data


async def _read(reader, n=None):
    if n is None:
        return await asyncio.wait_for(reader.readline(), IDLE)
    return await asyncio.wait_for(reader.readexactly(n), IDLE)


async def handle_http(reader, writer):
    ip, port = writer.get_extra_info("peername")[:2]
    try:
        # 1. Request line: "POST /login HTTP/1.1"
        request_line = (await _read(reader)).decode("latin-1").split()
        if len(request_line) < 3:
            return
        method, path = request_line[0], request_line[1][:200]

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
        log_event(DB, ip, port, SVC, "request", f"{method} {path} UA={ua}")

        # 5. Respond
        if method == "POST":
            form = parse_qs(body.decode("utf-8", errors="replace"))
            user = form.get("username", [""])[0][:100]
            pwd = form.get("password", [""])[0][:100]
            log_event(DB, ip, port, SVC, "login", f"{user}:{pwd}")
            page = LOGIN_PAGE.format(message='<p class="err">Invalid username or password.</p>')
        else:
            page = LOGIN_PAGE.format(message="")
        writer.write(build_response(page))
        await writer.drain()
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
        pass
    except Exception as exc:
        log_event(DB, ip, port, SVC, "error", repr(exc))
    finally:
        writer.close()
