# honeypot/services/telnet_service.py: fake Telnet server (pure asyncio)
import asyncio
from honeypot.config import CFG, DB
from honeypot.db import log_event
from honeypot.shell import FakeShell
from honeypot.auth import check_login

SVC = "telnet"
HOST = CFG["fake_system"]["hostname"]
OS = CFG["fake_system"]["os_banner"]
IDLE = CFG["limits"]["idle_timeout_seconds"]
MAX_SESSION = CFG["limits"]["max_session_seconds"]
MAX_LINE = CFG["limits"]["max_line_bytes"]
ACCEPT_AFTER = CFG["auth"]["accept_after_attempts"]

# Telnet protocol: control messages start with the byte IAC (255).
# Example: IAC WILL ECHO = "I (server) will handle echoing characters".
IAC, DONT, DO, WONT, WILL = 255, 254, 253, 252, 251
ECHO = 1


class TelnetIO:
    """Small helper: sends text, reads one line, hides telnet control bytes."""

    def __init__(self, reader, writer):
        self.r, self.w = reader, writer
        self._prev_cr = False       # telnet ends lines with "\r\n" or "\r\0": remember a previous \r

    async def send(self, text: str):
        self.w.write(text.replace("\n", "\r\n").encode())   # telnet needs \r\n
        await self.w.drain()

    async def set_server_echo(self, on: bool):
        # WILL ECHO -> client stops echoing locally (used so the password stays hidden)
        self.w.write(bytes([IAC, WILL if on else WONT, ECHO]))
        await self.w.drain()

    async def readline(self):
        """Read one line byte by byte. Returns None if the client disconnected."""
        buf = bytearray()
        while True:
            b = await asyncio.wait_for(self.r.read(1), IDLE)   # timeout = idle protection
            if not b:
                return None
            c = b[0]
            if c == IAC:                         # telnet negotiation: read and ignore it
                cmd = await asyncio.wait_for(self.r.read(1), IDLE)
                if not cmd:
                    return None
                if cmd[0] in (DO, DONT, WILL, WONT):
                    await asyncio.wait_for(self.r.read(1), IDLE)
                continue
            if c in (10, 13, 0):                 # \n, \r or NUL = end of line
                if c != 13 and self._prev_cr:    # the \n or \0 that follows a \r: skip it
                    self._prev_cr = False
                    continue
                if c == 0:
                    continue
                self._prev_cr = (c == 13)
                return buf.decode("utf-8", errors="replace")
            self._prev_cr = False
            if c in (8, 127):                    # backspace
                if buf:
                    buf.pop()
                continue
            if len(buf) < MAX_LINE:              # ignore bytes beyond the limit
                buf.append(c)


async def _session(io: TelnetIO, ip: str, port: int):
    # ---- 1. Login phase ----
    attempts = 0
    while True:
        await io.send(f"\n{HOST} login: ")
        username = await io.readline()
        if username is None:
            return
        await io.set_server_echo(True)           # hide the password
        await io.send("Password: ")
        password = await io.readline()
        await io.set_server_echo(False)
        if password is None:
            return
        await io.send("\n")
        attempts += 1
        log_event(DB, ip, port, SVC, "login", f"{username}:{password}")   # <-- the intel
        if check_login(ip):
            break
        await io.send("Login incorrect\n")

    # ---- 2. Shell phase ----
    await io.send(f"\nWelcome to {OS}\n\n")
    shell = FakeShell(HOST, username or "root", OS)
    while True:
        await io.send(shell.prompt())
        line = await io.readline()
        if line is None:
            return
        line = line.strip()
        if not line:
            continue
        log_event(DB, ip, port, SVC, "command", line)
        output, quit_ = await asyncio.to_thread(shell.run, line)
        if output:
            await io.send(output + "\n")
        if quit_:
            return


async def handle_telnet(reader, writer):
    """Called by asyncio for every new Telnet connection."""
    ip, port = writer.get_extra_info("peername")[:2]
    log_event(DB, ip, port, SVC, "connect")
    io = TelnetIO(reader, writer)
    try:
        # wait_for = hard limit on the total session length
        await asyncio.wait_for(_session(io, ip, port), MAX_SESSION)
    except (asyncio.TimeoutError, ConnectionError):
        pass                                     # normal: idle, or attacker dropped
    except Exception as exc:                     # never let one attacker crash the server
        log_event(DB, ip, port, SVC, "error", repr(exc))
    finally:
        log_event(DB, ip, port, SVC, "disconnect")
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
