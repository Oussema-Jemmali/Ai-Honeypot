# honeypot/shell.py: a FAKE shell. It never runs anything on the real system.
# Every command is a lookup in a Python dictionary or a hard-coded string.
# No os.system, no subprocess, no eval anywhere in this project.
import posixpath
import shlex

# Fake directory tree: path -> list of entries
FAKE_FS = {
    "/":     ["bin", "boot", "dev", "etc", "home", "opt", "root", "tmp", "usr", "var"],
    "/root": [".bash_history", ".bashrc", ".ssh", "backup.tar.gz", "notes.txt"],
    "/etc":  ["hostname", "hosts", "os-release", "passwd", "shadow", "ssh"],
    "/home": ["admin"],
    "/tmp":  [],
    "/var":  ["backups", "log", "www"],
}

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "admin:x:1000:1000:admin:/home/admin:/bin/bash\n"
    "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin"
)


class FakeShell:
    """One instance per attacker session (keeps the current directory, user...)."""

    def __init__(self, hostname: str, user: str, os_banner: str = "Ubuntu 20.04.6 LTS"):
        self.hostname = hostname
        self.user = user
        self.os_banner = os_banner
        self.home = "/root" if user == "root" else f"/home/{user}"
        self.cwd = self.home
        self.fs = dict(FAKE_FS)                 # copy so sessions never modify the shared dict
        self.fs.setdefault(self.home, [".bashrc"])
        self.files = {                          # fake file contents
            "/etc/passwd": PASSWD,
            "/etc/hostname": hostname,
            "/etc/os-release": f'NAME="Ubuntu"\nVERSION="{os_banner}"\nID=ubuntu',
            "/root/notes.txt": "TODO: rotate backup passwords",
        }

    # ---- helpers ----
    def prompt(self) -> str:
        path = "~" if self.cwd == self.home else self.cwd
        symbol = "#" if self.user == "root" else "$"
        return f"{self.user}@{self.hostname}:{path}{symbol} "

    def _resolve(self, p: str) -> str:
        """Turn a relative path into an absolute one (handles .. and .)."""
        if not p.startswith("/"):
            p = posixpath.join(self.cwd, p)
        return posixpath.normpath(p)

    # ---- main entry point ----
    def run(self, line: str):
        """Return (output_text, should_disconnect)."""
        try:
            parts = shlex.split(line)           # splits like a real shell, respects quotes
        except ValueError:
            return "bash: syntax error: unexpected end of file", False
        if not parts:
            return "", False

        cmd, args = parts[0], parts[1:]
        # Look up a method named cmd_<name>. The "cmd_" prefix means the attacker
        # can only ever reach the methods below, nothing else in the program.
        handler = getattr(self, f"cmd_{cmd}", None)
        if handler is None:
            return f"bash: {cmd}: command not found", False
        return handler(args)

    # ---- fake commands: each returns (output, disconnect?) ----
    def cmd_whoami(self, a): return self.user, False
    def cmd_hostname(self, a): return self.hostname, False
    def cmd_pwd(self, a): return self.cwd, False
    def cmd_echo(self, a): return " ".join(a), False
    def cmd_uptime(self, a): return " 10:42:17 up 23 days,  4:12,  1 user,  load average: 0.08, 0.03, 0.01", False
    def cmd_exit(self, a): return "logout", True
    cmd_logout = cmd_exit

    def cmd_id(self, a):
        if self.user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)", False
        return f"uid=1000({self.user}) gid=1000({self.user}) groups=1000({self.user})", False

    def cmd_uname(self, a):
        if "-a" in a:
            return f"Linux {self.hostname} 5.4.0-150-generic #167-Ubuntu SMP x86_64 GNU/Linux", False
        return "Linux", False

    def cmd_cd(self, a):
        target = self._resolve(a[0]) if a else self.home
        if target in self.fs:
            self.cwd = target
            return "", False
        return f"bash: cd: {a[0]}: No such file or directory", False

    def cmd_ls(self, a):
        paths = [x for x in a if not x.startswith("-")]     # ignore flags like -la
        target = self._resolve(paths[0]) if paths else self.cwd
        if target in self.fs:
            return "  ".join(self.fs[target]), False
        return f"ls: cannot access '{paths[0]}': No such file or directory", False

    def cmd_cat(self, a):
        if not a:
            return "", False
        path = self._resolve(a[0])
        if path == "/etc/shadow":
            return "cat: /etc/shadow: Permission denied", False
        if path in self.files:
            return self.files[path], False
        return f"cat: {a[0]}: No such file or directory", False

    def cmd_ps(self, a):
        return ("  PID TTY          TIME CMD\n"
                "  812 pts/0    00:00:00 bash\n"
                "  977 pts/0    00:00:00 ps"), False

    def cmd_ifconfig(self, a):
        return ("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                "        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255"), False

    # Attackers love downloading malware. We never download anything: we just
    # pretend the network is down. The command (with its URL) is still logged
    # by the service = free threat intelligence.
    def cmd_wget(self, a):
        return "Connecting... failed: Connection timed out.", False

    def cmd_curl(self, a):
        return "curl: (7) Failed to connect: Connection timed out", False
