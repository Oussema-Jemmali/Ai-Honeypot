# honeypot/shell.py: a FAKE shell. It never runs anything on the real system.
# Files and directories live in Python dicts (one copy per session).
# Commands the shell doesn't know are sent to the local LLM, which only
# produces TEXT. No os.system, no subprocess, no eval anywhere in this project.
import copy
import posixpath
import shlex
import time

# Fake directory tree: path -> list of entries
FAKE_FS = {
    "/":        ["bin", "boot", "dev", "etc", "home", "opt", "root", "tmp", "usr", "var"],
    "/root":    [".bash_history", ".bashrc", ".ssh", "backup.tar.gz", "notes.txt"],
    "/etc":     ["hostname", "hosts", "os-release", "passwd", "shadow", "ssh"],
    "/home":    ["admin"],
    "/tmp":     [],
    "/var":     ["backups", "log", "www"],
    "/var/log": ["auth.log", "kern.log", "syslog"],
}

# Directories that appear in listings: make them real so `cd` works on them
EXTRA_DIRS = ["/bin", "/boot", "/dev", "/opt", "/usr", "/etc/ssh",
              "/var/backups", "/var/www", "/root/.ssh", "/home/admin"]

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "admin:x:1000:1000:admin:/home/admin:/bin/bash\n"
    "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin"
)

SHADOW = (
    "root:$6$fake$Qm3yTt0a1ZpLw8xRk2dVn9sBc4uEoJf7hGiA5lKz:19500:0:99999:7:::\n"
    "admin:$6$fake$Zx8cVb2nMq1wErTy6uIoP3aSdFgHjKl9ZxCvBn4m:19500:0:99999:7:::"
)

MAX_HISTORY = 20


class FakeShell:
    """One instance per attacker session (keeps cwd, files created, history...)."""

    def __init__(self, hostname: str, user: str,
                 os_banner: str = "Ubuntu 20.04.6 LTS", llm=None):
        self.hostname = hostname
        self.user = user
        self.os_banner = os_banner
        self.llm = llm                          # OllamaClient or None
        self.home = "/root" if user == "root" else f"/home/{user}"
        self.cwd = self.home

        # deepcopy: the lists inside FAKE_FS must NOT be shared between sessions,
        # otherwise a `touch` in one session would show up in all the others.
        self.fs = copy.deepcopy(FAKE_FS)
        self.fs.setdefault(self.home, [".bashrc"])
        for d in EXTRA_DIRS:
            self.fs.setdefault(d, [])
        if user != "root" and user not in self.fs["/home"]:
            self.fs["/home"].append(user)

        self.files = {                          # fake file contents
            "/etc/passwd": PASSWD,
            "/etc/shadow": SHADOW,
            "/etc/hostname": hostname,
            "/etc/os-release": f'NAME="Ubuntu"\nVERSION="{os_banner}"\nID=ubuntu',
            "/root/notes.txt": "TODO: rotate backup passwords",
            "/root/.bashrc": "# ~/.bashrc: executed by bash(1) for non-login shells.",
            "/root/.bash_history": "ls -la\ncd /var/backups\ntar czf backup.tar.gz /var/www\nexit",
        }
        self.created = {}                       # path -> timestamp, for files made in this session
        self.history = []                       # [(command, output)] given to the LLM as context

    # ------------------------------------------------------------------ helpers
    def prompt(self) -> str:
        path = "~" if self.cwd == self.home else self.cwd
        symbol = "#" if self.user == "root" else "$"
        return f"{self.user}@{self.hostname}:{path}{symbol} "

    def _resolve(self, p: str) -> str:
        """Turn a relative path into an absolute one (handles .. and .)."""
        if not p.startswith("/"):
            p = posixpath.join(self.cwd, p)
        return posixpath.normpath(p)

    def _expand(self, tok: str) -> str:
        if tok == "~":
            return self.home
        if tok.startswith("~/"):
            tok = self.home + tok[1:]
        return tok.replace("$HOME", self.home).replace("$USER", self.user)

    @staticmethod
    def _parent(p: str) -> str:
        return posixpath.dirname(p) or "/"

    def _is_dir(self, p: str) -> bool:
        return p in self.fs

    def _exists(self, p: str) -> bool:
        return (p in self.fs or p in self.files
                or posixpath.basename(p) in self.fs.get(self._parent(p), []))

    def _can_write(self, p: str) -> bool:
        if self.user == "root":
            return True
        return (p == self.home or p.startswith(self.home + "/")
                or p == "/tmp" or p.startswith("/tmp/"))

    def _add(self, p: str, content: str = "", is_dir: bool = False):
        """Create a file or directory (the parent directory must already exist)."""
        parent, name = self._parent(p), posixpath.basename(p)
        if name not in self.fs[parent]:
            self.fs[parent].append(name)
        if is_dir:
            self.fs.setdefault(p, [])
        else:
            self.files[p] = content
        self.created[p] = time.strftime("%b %d %H:%M")

    def _remove(self, p: str):
        """Delete a file or a whole directory tree."""
        for key in [k for k in self.fs if k == p or k.startswith(p + "/")]:
            del self.fs[key]
        for key in [k for k in self.files if k == p or k.startswith(p + "/")]:
            del self.files[key]
        for key in [k for k in self.created if k == p or k.startswith(p + "/")]:
            del self.created[key]
        parent = self._parent(p)
        if parent in self.fs and posixpath.basename(p) in self.fs[parent]:
            self.fs[parent].remove(posixpath.basename(p))

    def _copy_tree(self, src: str, dst: str):
        if src in self.fs:
            self._add(dst, is_dir=True)
            for name in list(self.fs[src]):
                self._copy_tree(posixpath.join(src, name), posixpath.join(dst, name))
        else:
            self._add(dst, content=self.files.get(src, ""))

    def _state(self) -> str:
        """Short summary of the real session state, given to the LLM as context."""
        here = " ".join(sorted(self.fs.get(self.cwd, []))) or "(empty)"
        return (f"user={self.user}\nhostname={self.hostname}\n"
                f"os={self.os_banner}, kernel 5.4.0-150-generic\n"
                f"cwd={self.cwd}\nfiles in cwd: {here}")

    def _ask_llm(self, line: str):
        parts = line.split()
        name = parts[0] if parts else line
        if self.llm is None:
            return f"bash: {name}: command not found", False
        try:
            out = self.llm.respond(line, self._state(), self.history)
        except Exception:
            out = f"bash: {name}: command not found"
        return out, False

    # ------------------------------------------------------------ main entry point
    def run(self, line: str):
        """Return (output_text, should_disconnect)."""
        line = line.strip()
        if not line:
            return "", False
        try:
            lex = shlex.shlex(line, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            tokens = list(lex)                  # splits like a real shell, respects quotes
        except ValueError:
            return "bash: syntax error: unexpected end of file", False
        if not tokens:
            return "", False

        # pipes, background jobs, subshells...: too complex for our mini-shell -> LLM
        if any(t in ("|", "||", "&", "<", "(", ")") for t in tokens):
            out, disconnect = self._ask_llm(line)
        else:
            out, disconnect = self._run_sequence(tokens)

        self.history.append((line, out))
        del self.history[:-MAX_HISTORY]
        return out, disconnect

    def _run_sequence(self, tokens):
        """Handle `cmd1 ; cmd2` and `cmd1 && cmd2`."""
        segments, current = [], []
        for t in tokens:
            if t in (";", "&&"):
                segments.append(current)
                current = []
            else:
                current.append(t)
        segments.append(current)

        outputs = []
        for seg in segments:
            if not seg:
                continue
            out, disconnect = self._run_simple([self._expand(t) for t in seg])
            if out:
                outputs.append(out)
            if disconnect:
                return "\n".join(outputs), True
        return "\n".join(outputs), False

    def _run_simple(self, tokens):
        # --- redirection: cmd > file   /   cmd >> file
        redirect = None
        for i, t in enumerate(tokens):
            if t in (">", ">>"):
                if i + 1 >= len(tokens):
                    return "bash: syntax error near unexpected token `newline'", False
                redirect = (t, tokens[i + 1])
                tokens = tokens[:i] + tokens[i + 2:]
                break

        if tokens:
            cmd, args = tokens[0], tokens[1:]
            # Only methods named cmd_<name> are reachable by the attacker.
            handler = getattr(self, f"cmd_{cmd}", None)
            if handler is not None:
                out, disconnect = handler(args)
            else:
                out, disconnect = self._ask_llm(shlex.join(tokens))
        else:
            out, disconnect = "", False

        if redirect:
            err = self._write_redirect(redirect[0], redirect[1], out)
            return err, disconnect
        return out, disconnect

    def _write_redirect(self, op: str, target: str, text: str) -> str:
        t = self._resolve(target)
        if not self._is_dir(self._parent(t)):
            return f"bash: {target}: No such file or directory"
        if self._is_dir(t):
            return f"bash: {target}: Is a directory"
        if not self._can_write(t):
            return f"bash: {target}: Permission denied"
        old = self.files.get(t, "") if op == ">>" else ""
        new = old + ("\n" if old and text else "") + text
        self._add(t, content=new)
        return ""

    # -------------------------------------------- fake commands: (output, disconnect?)
    def cmd_whoami(self, a): return self.user, False
    def cmd_hostname(self, a): return self.hostname, False
    def cmd_pwd(self, a): return self.cwd, False
    def cmd_uptime(self, a): return " 10:42:17 up 23 days,  4:12,  1 user,  load average: 0.08, 0.03, 0.01", False
    def cmd_exit(self, a): return "logout", True
    cmd_logout = cmd_exit

    def cmd_echo(self, a):
        interpret = False
        while a and a[0] in ("-n", "-e", "-ne", "-en"):
            if "e" in a[0]:
                interpret = True
            a = a[1:]
        text = " ".join(a)
        if interpret:
            text = text.replace("\\n", "\n").replace("\\t", "\t")
        return text, False

    def cmd_id(self, a):
        if self.user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)", False
        return f"uid=1000({self.user}) gid=1000({self.user}) groups=1000({self.user})", False

    def cmd_uname(self, a):
        """Return consistent fake kernel/system information for common flags."""
        kernel = "5.4.0-150-generic"
        if "-a" in a or "--all" in a:
            return (f"Linux {self.hostname} {kernel} #167-Ubuntu SMP x86_64 GNU/Linux", False)
        if "-r" in a or "--kernel-release" in a:
            return kernel, False
        if "-n" in a or "--nodename" in a:
            return self.hostname, False
        if "-m" in a or "--machine" in a:
            return "x86_64", False
        if "-o" in a or "--operating-system" in a:
            return "GNU/Linux", False
        if "-v" in a or "--kernel-version" in a:
            return "#167-Ubuntu SMP", False
        if "-s" in a or not a:
            return "Linux", False
        return "Linux", False

    def cmd_cd(self, a):
        target = self._resolve(a[0]) if a else self.home
        if self._is_dir(target):
            self.cwd = target
            return "", False
        if self._exists(target):
            return f"bash: cd: {a[0]}: Not a directory", False
        return f"bash: cd: {a[0]}: No such file or directory", False

    def cmd_ls(self, a):
        flags = "".join(x[1:] for x in a if x.startswith("-") and len(x) > 1)
        paths = [x for x in a if not x.startswith("-")] or ["."]
        long = "l" in flags
        blocks = []
        for p in paths:
            t = self._resolve(p)
            if not self._exists(t):
                blocks.append(f"ls: cannot access '{p}': No such file or directory")
                continue
            if self._is_dir(t):
                names = sorted(self.fs[t])
                if "a" in flags:
                    names = [".", ".."] + names
                else:
                    names = [n for n in names if not n.startswith(".")]
                body = self._format_ls(t, names, long)
                blocks.append(f"{p}:\n{body}" if len(paths) > 1 else body)
            else:
                blocks.append(self._format_ls(self._parent(t), [posixpath.basename(t)], long))
        return "\n".join(b for b in blocks if b), False

    def _format_ls(self, directory, names, long):
        if not long:
            return "  ".join(names)
        lines = [f"total {4 * len(names)}"]
        for n in names:
            if n == ".":
                full = directory
            elif n == "..":
                full = self._parent(directory)
            else:
                full = posixpath.join(directory, n)
            is_dir = self._is_dir(full)
            perm = "drwxr-xr-x" if is_dir else "-rw-r--r--"
            size = 4096 if is_dir else len(self.files.get(full, ""))
            owner = self.user if full in self.created else "root"
            date = self.created.get(full, "Oct 12 09:14")
            lines.append(f"{perm} 1 {owner} {owner} {size:>5} {date} {n}")
        return "\n".join(lines)

    def cmd_cat(self, a):
        out = []
        for p in [x for x in a if not x.startswith("-")]:
            path = self._resolve(p)
            if path == "/etc/shadow" and self.user != "root":
                out.append("cat: /etc/shadow: Permission denied")
            elif self._is_dir(path):
                out.append(f"cat: {p}: Is a directory")
            elif self._exists(path):
                out.append(self.files.get(path, ""))
            else:
                out.append(f"cat: {p}: No such file or directory")
        return "\n".join(o for o in out if o != ""), False

    def cmd_touch(self, a):
        targets = [x for x in a if not x.startswith("-")]
        if not targets:
            return "touch: missing file operand\nTry 'touch --help' for more information.", False
        out = []
        for p in targets:
            t = self._resolve(p)
            if self._exists(t):
                continue
            if not self._is_dir(self._parent(t)):
                out.append(f"touch: cannot touch '{p}': No such file or directory")
            elif not self._can_write(t):
                out.append(f"touch: cannot touch '{p}': Permission denied")
            else:
                self._add(t)
        return "\n".join(out), False

    def cmd_mkdir(self, a):
        parents = "-p" in a
        targets = [x for x in a if not x.startswith("-")]
        if not targets:
            return "mkdir: missing operand\nTry 'mkdir --help' for more information.", False
        out = []
        for p in targets:
            t = self._resolve(p)
            if self._exists(t):
                if not parents:
                    out.append(f"mkdir: cannot create directory '{p}': File exists")
            elif not self._can_write(t):
                out.append(f"mkdir: cannot create directory '{p}': Permission denied")
            elif parents:
                self._mkdir_p(t)
            elif not self._is_dir(self._parent(t)):
                out.append(f"mkdir: cannot create directory '{p}': No such file or directory")
            else:
                self._add(t, is_dir=True)
        return "\n".join(out), False

    def _mkdir_p(self, t):
        parent = self._parent(t)
        if parent != t and not self._is_dir(parent):
            self._mkdir_p(parent)
        self._add(t, is_dir=True)

    def cmd_rm(self, a):
        flags = "".join(x[1:] for x in a if x.startswith("-") and len(x) > 1)
        recursive = "r" in flags or "R" in flags
        force = "f" in flags
        targets = [x for x in a if not x.startswith("-")]
        if not targets:
            return "rm: missing operand\nTry 'rm --help' for more information.", False
        out = []
        for p in targets:
            t = self._resolve(p)
            if t == "/":
                out.append("rm: it is dangerous to operate recursively on '/'\n"
                           "rm: use --no-preserve-root to override this failsafe")
            elif not self._exists(t):
                if not force:
                    out.append(f"rm: cannot remove '{p}': No such file or directory")
            elif not self._can_write(t):
                out.append(f"rm: cannot remove '{p}': Permission denied")
            elif self._is_dir(t) and not recursive:
                out.append(f"rm: cannot remove '{p}': Is a directory")
            else:
                self._remove(t)
                if self.cwd == t or self.cwd.startswith(t + "/"):
                    self.cwd = self._parent(t)
        return "\n".join(out), False

    def _copy_or_move(self, name, a, move):
        flags = "".join(x[1:] for x in a if x.startswith("-") and len(x) > 1)
        recursive = "r" in flags or "R" in flags
        args = [x for x in a if not x.startswith("-")]
        if len(args) < 2:
            return f"{name}: missing destination file operand after '{args[0]}'" if args \
                else f"{name}: missing file operand", False
        *sources, dst_arg = args
        dst = self._resolve(dst_arg)
        out = []
        for s in sources:
            src = self._resolve(s)
            if not self._exists(src):
                out.append(f"{name}: cannot stat '{s}': No such file or directory")
                continue
            if self._is_dir(src) and not recursive and not move:
                out.append(f"{name}: -r not specified; omitting directory '{s}'")
                continue
            final = posixpath.join(dst, posixpath.basename(src)) if self._is_dir(dst) else dst
            if not self._is_dir(self._parent(final)):
                out.append(f"{name}: cannot create regular file '{dst_arg}': No such file or directory")
            elif not self._can_write(final):
                out.append(f"{name}: cannot create regular file '{dst_arg}': Permission denied")
            elif final == src or final.startswith(src + "/"):
                out.append(f"{name}: cannot copy '{s}' into itself")
            else:
                self._copy_tree(src, final)
                if move:
                    self._remove(src)
        return "\n".join(out), False

    def cmd_cp(self, a): return self._copy_or_move("cp", a, move=False)
    def cmd_mv(self, a): return self._copy_or_move("mv", a, move=True)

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
