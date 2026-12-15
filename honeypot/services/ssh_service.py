# honeypot/services/ssh_service.py: fake SSH server with paramiko (one thread per connection)
import os
import socket
import threading
import time
import logging
import paramiko
from honeypot.config import CFG, ROOT, DB
from honeypot.db import log_event
from honeypot.shell import FakeShell
from honeypot.ai.ollama_client import OllamaClient
from honeypot.auth import check_login
logger = logging.getLogger(__name__)

SVC = "ssh"
HOST = CFG["fake_system"]["hostname"]
OS = CFG["fake_system"]["os_banner"]
IDLE = CFG["limits"]["idle_timeout_seconds"]
MAX_SESSION = CFG["limits"]["max_session_seconds"]
MAX_LINE = CFG["limits"]["max_line_bytes"]
ACCEPT_AFTER = CFG["auth"]["accept_after_attempts"]
BANNER = CFG["ssh"]["banner"]

# Limits how many SSH threads can exist at once (anti-flood)
_slots = threading.BoundedSemaphore(CFG["limits"]["max_ssh_connections"])


def load_host_key():
    """The host key is the server's identity. Generate it once, then reuse it,
    otherwise attackers would see a different server identity at each restart."""
    path = ROOT / CFG["ssh"]["host_key_path"]
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    os.chmod(path, 0o600)                        # private key: owner only
    return key


class HoneypotSSH(paramiko.ServerInterface):
    """paramiko calls these methods to ask 'do we allow this?'. We log and decide."""

    def __init__(self, ip, port):
        self.ip, self.port = ip, port
        self.attempts = 0
        self.username = None
        self.exec_command = None
        self.ready = threading.Event()           # set when attacker asks for a shell / command

    def get_allowed_auths(self, username):
        return "password"                        # only password auth: we want passwords

    def check_auth_password(self, username, password):
        self.attempts += 1
        log_event(DB, self.ip, self.port, SVC, "login", f"{username}:{password}")
        if check_login(self.ip):
            self.username = username
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pw, ph, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.ready.set()
        return True

    def check_channel_exec_request(self, channel, command):
        # bots often run:  ssh host "uname -a"  (no interactive shell)
        self.exec_command = command.decode("utf-8", errors="replace")
        self.ready.set()
        return True
    # NOT overridden on purpose: port forwarding / tunnels stay refused by default.
    # The honeypot can never be used as a relay to attack someone else.


def _build_llm():
    """Create the optional local Ollama client from config.yaml.

    Expected shape: ai: {enabled: true, model: phi3, host: http://127.0.0.1:11434,
    timeout: 20}. The url key is also accepted as an alias for host.
    """
    ai_cfg = CFG.get("ai", {}) or {}
    if not isinstance(ai_cfg, dict) or not ai_cfg.get("enabled", False):
        logger.info("AI fallback is disabled in config.yaml")
        return None

    model = ai_cfg.get("model", "phi3")
    url = ai_cfg.get("host") or ai_cfg.get("url") or "http://127.0.0.1:11434"
    timeout = ai_cfg.get("timeout_seconds", ai_cfg.get("timeout", 20))
    try:
        client = OllamaClient(model=model, url=url, timeout=timeout)
        logger.info("Ollama fallback enabled (model=%s, url=%s)", model, url)
        return client
    except (TypeError, ValueError) as exc:
        logger.exception("Invalid AI configuration; using static fake shell only: %s", exc)
        return None


def _shell_loop(chan, shell, ip, port):
    def send(text):
        chan.send(text.replace("\n", "\r\n").encode())

    send(f"Welcome to {OS}\n\n")
    send(shell.prompt())
    buf, skip, start = "", 0, time.time()

    while time.time() - start < MAX_SESSION:
        try:
            data = chan.recv(1024)
        except socket.timeout:                   # idle too long
            return
        if not data:                             # attacker disconnected
            return
        for c in data:                           # c is an int (byte value)
            if skip:                             # swallow arrow-key escape sequences
                skip -= 1
                continue
            if c == 27:
                skip = 2
            elif c in (13, 10):                  # Enter
                send("\n")
                line, buf = buf.strip(), ""
                if line:
                    log_event(DB, ip, port, SVC, "command", line)
                    output, quit_ = shell.run(line)
                    if output:
                        send(output + "\n")
                    if quit_:
                        return
                send(shell.prompt())
            elif c in (8, 127):                  # backspace
                if buf:
                    buf = buf[:-1]
                    chan.send(b"\b \b")
            elif c == 3:                         # Ctrl+C
                buf = ""
                send("^C\n" + shell.prompt())
            elif c == 4 and not buf:             # Ctrl+D = logout
                send("logout\n")
                return
            elif 32 <= c < 127 and len(buf) < MAX_LINE:
                buf += chr(c)
                chan.send(bytes([c]))            # echo the typed character


def handle_connection(sock, addr, host_key):
    ip, port = addr[:2]
    log_event(DB, ip, port, SVC, "connect")
    transport = None
    try:
        transport = paramiko.Transport(sock)
        transport.local_version = BANNER          # pretend to be OpenSSH on Ubuntu
        transport.add_server_key(host_key)
        server = HoneypotSSH(ip, port)
        transport.start_server(server=server)
        chan = transport.accept(30)              # wait for the client to open a channel
        if chan is None:
            return
        chan.settimeout(IDLE)
        if not server.ready.wait(10):
            return
        llm = _build_llm()
        shell = FakeShell(HOST, server.username or "root", OS, llm=llm)
        if server.exec_command:
            log_event(DB, ip, port, SVC, "command", server.exec_command)
            output, _ = shell.run(server.exec_command)
            if output:
                chan.send((output + "\n").encode())
            chan.send_exit_status(0)
        else:
            _shell_loop(chan, shell, ip, port)
        chan.close()
    except Exception as exc:                     # scanners send garbage: never crash
        log_event(DB, ip, port, SVC, "error", repr(exc))
    finally:
        log_event(DB, ip, port, SVC, "disconnect")
        if transport is not None:
            transport.close()
        else:
            try:
                sock.close()
            except OSError:
                pass
        _slots.release()


def run_ssh_server():
    """Blocking accept loop. main.py runs it in a background thread."""
    host_key = load_host_key()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)   # restart without "address in use"
    srv.bind((CFG["network"]["bind_ip"], CFG["network"]["ssh_port"]))
    srv.listen(100)
    print(f"SSH listening on port {CFG['network']['ssh_port']}")
    while True:
        client, addr = srv.accept()
        if not _slots.acquire(blocking=False):   # too many connections: drop the new one
            client.close()
            continue
        threading.Thread(target=handle_connection,
                         args=(client, addr, host_key), daemon=True).start()
