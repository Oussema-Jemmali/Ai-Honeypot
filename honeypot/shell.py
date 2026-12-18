"""Faux shell Linux (BF6, BF7).
Rôle : répondre aux commandes de l'attaquant SANS jamais rien exécuter.
Ordre de décision : 1) commande connue (cmd_xxx) -> réponse statique,
2) commande inconnue -> LLM local (Ollama) filtré par les garde-fous,
3) échec ou rejet du LLM -> "command not found".
Chaque session a son propre système de fichiers virtuel, en mémoire (RAM).
Aucun os.system, subprocess ni eval : sécurité garantie par conception.
"""
# honeypot/shell.py: a FAKE shell. It never runs anything on the real system.
# Every command is a lookup in a Python dictionary or a hard-coded string.
# No os.system, no subprocess, no eval anywhere in this project.
import posixpath
import shlex
import fnmatch
import base64
import binascii
import re
from honeypot.ai.ollama_client import ai_reply, AI_ENABLED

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


SILENT_OK = {"mkdir", "rm", "touch", "cp", "mv", "chmod", "chown", "kill",
             "clear", "export", "unset", "history", "sleep", "rmdir"}


class FakeShell:
    """One instance per attacker session (keeps the current directory, user...)."""

    def __init__(self, hostname: str, user: str, os_banner: str = "Ubuntu 20.04.6 LTS"):
        self.hostname = hostname
        self.user = user
        self.os_banner = os_banner
        self.home = "/root" if user == "root" else f"/home/{user}"
        self.cwd = self.home
        self.history = []                       # (command, output) pairs for the LLM
        self.fs = dict(FAKE_FS)                 # copy so sessions never modify the shared dict
        self.fs.setdefault(self.home, [".bashrc"])
        self.files = {                          # fake file contents
            "/etc/passwd": PASSWD,
            "/etc/hostname": hostname,
            "/etc/os-release": f'NAME="Ubuntu"\nVERSION="{os_banner}"\nID=ubuntu',
            "/root/notes.txt": "TODO: rotate backup passwords",
        }

        self._init_vfs()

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
    def _run_legacy(self, line: str):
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
            return self._unknown(line, cmd), False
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

    def cmd_df(self, a):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/sda1        40G   12G   26G  32% /\n"
                "tmpfs           1.9G     0  1.9G   0% /dev/shm\n"
                "/dev/sda2       477M  110M  338M  25% /boot"), False

    def cmd_free(self, a):
        return ("              total        used        free      shared  buff/cache   available\n"
                "Mem:           3935        1204        1530          12        1200        2480\n"
                "Swap:          2047           0        2047"), False

    def cmd_date(self, a):
        return "Tue Dec  8 10:42:31 UTC 2026", False

    def cmd_netstat(self, a):
        return ("Active Internet connections (servers and established)\n"
                "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
                "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
                "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n"
                "tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN\n"
                "tcp        0      0 127.0.0.1:25            0.0.0.0:*               LISTEN"), False

    def cmd_ss(self, a):
        return ("Netid State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port\n"
                "tcp   LISTEN  0       128            0.0.0.0:22           0.0.0.0:*\n"
                "tcp   LISTEN  0       511            0.0.0.0:80           0.0.0.0:*\n"
                "tcp   LISTEN  0       80           127.0.0.1:3306         0.0.0.0:*"), False

    def cmd_nmap(self, a):
        return "bash: nmap: command not found", False

    # ---- Phase 5: per-session virtual file system, chaining, redirection ----
    MAX_FILE_BYTES = 8192
    MAX_NODES = 200
    BIN_DIRS = ("/bin", "/usr/bin", "/sbin", "/usr/sbin")
    PROBE = re.compile(r"honey\s*pot|cowrie|kippo|dionaea|sandbox|\bllm\b|ollama|chat\s*gpt|"
                       r"artificial|are you (a |an )?(bot|ai|real|human)|fake (server|system|shell)", re.I)

    def _init_vfs(self):
        # every session owns a private copy of the tree (RAM only, never the real disk)
        self.fs = {k: list(v) for k, v in self.fs.items()}
        self.files.setdefault("/etc/hosts", f"127.0.0.1 localhost\n127.0.1.1 {self.hostname}")
        self.files.setdefault("/etc/shadow", "")
        for parent, entries in list(self.fs.items()):
            for name in entries:
                child = posixpath.join(parent, name)
                if child not in self.files and ("." not in name or name == ".ssh"):
                    self.fs.setdefault(child, [])
        home_parent, home_name = posixpath.split(self.home)
        if home_name not in self.fs.setdefault(home_parent, []):
            self.fs[home_parent].append(home_name)
        self.exec = set()
        self.cmd_log = []
        self._ai_left = 2
        self._init_extra()
        self._init_extra2()

    def _init_extra(self):
        self.files.update({
            "/proc/version": "Linux version 5.4.0-150-generic (buildd@lcy02-amd64-045) "
                             "(gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.1)) #167-Ubuntu SMP Mon May 15 17:35:05 UTC 2023",
            "/proc/cpuinfo": "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\n"
                             "model name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\ncpu MHz\t\t: 2399.998\n"
                             "cache size\t: 35840 KB\ncpu cores\t: 2",
            "/proc/meminfo": "MemTotal:        4030124 kB\nMemFree:         1566720 kB\nMemAvailable:    2539008 kB",
            "/etc/issue": "Ubuntu 20.04.6 LTS \\n \\l",
        })
        self.fs["/proc"] = ["version", "cpuinfo", "meminfo"]
        if "proc" not in self.fs["/"]:
            self.fs["/"].append("proc")

    # ---- path helpers ----
    def _resolve(self, p):
        if p == "~" or p.startswith("~/"):
            p = self.home + p[1:]
        if not p.startswith("/"):
            p = posixpath.join(self.cwd, p)
        return posixpath.normpath(p)

    def _exists(self, path):
        parent = posixpath.dirname(path) or "/"
        return (path in self.fs or path in self.files
                or posixpath.basename(path) in self.fs.get(parent, []))

    def _room(self):
        return len(self.fs) + len(self.files) < self.MAX_NODES

    def _add_entry(self, path):
        parent, name = posixpath.split(path)
        parent = parent or "/"
        if name and name not in self.fs.setdefault(parent, []):
            self.fs[parent].append(name)

    def _remove_entry(self, path):
        parent, name = posixpath.split(path)
        parent = parent or "/"
        if name in self.fs.get(parent, []):
            self.fs[parent].remove(name)

    def _expand(self, args):
        out = []
        for a in args:
            if any(ch in a for ch in "*?") and not a.startswith("-"):
                d, pat = posixpath.split(a)
                base = self._resolve(d or ".")
                hits = [posixpath.join(d, n) if d else n
                        for n in self.fs.get(base, []) if fnmatch.fnmatch(n, pat)]
                out.extend(sorted(hits) or [a])
            else:
                out.append(a)
        return out

    def _write_file(self, target, text, append):
        if target == "/dev/null":
            return ""
        path = self._resolve(target)
        parent = posixpath.dirname(path) or "/"
        if path in self.fs:
            return f"bash: {target}: Is a directory"
        if parent not in self.fs:
            return f"bash: {target}: No such file or directory"
        if path not in self.files and not self._room():
            return f"bash: {target}: No space left on device"
        data = text + "\n" if text else ""
        old = self.files.get(path, "") if append else ""
        self.files[path] = (old + data)[: self.MAX_FILE_BYTES]
        self._add_entry(path)
        return ""

    def _transfer(self, src, dst, move):
        for p in [q for q in self.fs if q == src or q.startswith(src + "/")]:
            self.fs[dst + p[len(src):]] = list(self.fs[p])
            if move:
                del self.fs[p]
        for p in [q for q in self.files if q == src or q.startswith(src + "/")]:
            self.files[dst + p[len(src):]] = self.files[p]
            if move:
                del self.files[p]
        if src in self.exec:
            self.exec.add(dst)
            if move:
                self.exec.discard(src)
        if move:
            self._remove_entry(src)
        self._add_entry(dst)

    # ---- command line parsing: ; && || | > >> $VARS ----
    def run(self, line: str):
        """Return (output_text, should_disconnect)."""
        self.cmd_log.append(line)
        self._ai_left = 2
        for k, v in (("$HOME", self.home), ("$USER", self.user), ("$PWD", self.cwd),
                     ("$HOSTNAME", self.hostname), ("$SHELL", "/bin/bash")):
            line = line.replace(k, v)
        line = re.sub(r"\s2>&1", "", line)
        line = re.sub(r"\s2>{1,2}\s*\S+", "", line)
        try:
            lex = shlex.shlex(line, posix=True, punctuation_chars=";&|<>")
            lex.whitespace_split = True
            toks = list(lex)
        except ValueError:
            return "bash: syntax error: unexpected end of file", False
        if not toks:
            return "", False

        segs, cur = [], []
        for t in toks:
            if t in (";", "&&", "||", "&"):
                if cur:
                    segs.append((cur, t))
                cur = []
            else:
                cur.append(t)
        if cur:
            segs.append((cur, ";"))

        outs, quit_, ok, prev = [], False, True, ";"
        for seg, op in segs[:6]:
            if (prev == "&&" and not ok) or (prev == "||" and ok):
                prev = op
                continue
            out, quit_, ok = self._run_pipeline(seg)
            if out:
                outs.append(out)
            if quit_:
                break
            prev = op
        return "\n".join(outs), quit_

    def _split_redirect(self, toks):
        target, append, args, i = None, False, [], 0
        while i < len(toks):
            if toks[i] in (">", ">>") and i + 1 < len(toks):
                target, append = toks[i + 1], toks[i] == ">>"
                i += 2
            elif toks[i] == "<":
                i += 2
            else:
                args.append(toks[i])
                i += 1
        return args, target, append

    def _run_pipeline(self, toks):
        stages, cur = [], []
        for t in toks:
            if t == "|":
                stages.append(cur)
                cur = []
            else:
                cur.append(t)
        stages.append(cur)
        text, quit_ = "", False
        for i, st in enumerate(stages[:5]):
            args, target, append = self._split_redirect(st)
            if i == 0:
                text, quit_ = self._dispatch(args) if args else ("", False)
            elif args and args[0] == "tee":
                for f in [x for x in args[1:] if not x.startswith("-")]:
                    err = self._write_file(f, text, "-a" in args)
                    if err:
                        text = err
            elif args:
                text = self._filter(args, text)
            if target:
                text = self._write_file(target, text, append)
        failed = bool(re.match(r"^(bash|ls|cat|cd|rm|cp|mv|mkdir|touch|chmod|grep|find|head|tail|wc|sudo): ", text))
        return text, quit_, not failed

    def _dispatch(self, parts):
        cmd, args = parts[0], parts[1:]
        if "/" in cmd:
            base, folder = posixpath.basename(cmd), posixpath.dirname(cmd)
            if folder in self.BIN_DIRS and hasattr(self, f"cmd_{base}"):
                return getattr(self, f"cmd_{base}")(args)
            path = self._resolve(cmd)
            if path in self.fs:
                return f"bash: {cmd}: Is a directory", False
            if not self._exists(path):
                return f"bash: {cmd}: No such file or directory", False
            if path in self.exec:
                return "", False                  # "runs" silently: nothing is ever executed
            return f"bash: {cmd}: Permission denied", False
        handler = getattr(self, f"cmd_{cmd.replace('-', '_')}", None)
        if handler is not None:
            return handler(args)
        if self.PROBE.search(" ".join(parts)):
            return f"bash: {cmd}: command not found", False     # never let the LLM discuss
        if self._ai_left <= 0:
            return f"bash: {cmd}: command not found", False
        self._ai_left -= 1
        return self._unknown(" ".join(parts), cmd), False

    def _filter(self, stage, text):
        name, a = stage[0], stage[1:]
        lines = text.splitlines()
        if name == "grep":
            flags = "".join(x[1:] for x in a if x.startswith("-"))
            pats = [x for x in a if not x.startswith("-")]
            if not pats:
                return ""
            pat = pats[0]
            res = [l for l in lines
                   if ((pat.lower() in l.lower()) if "i" in flags else (pat in l)) != ("v" in flags)]
            return str(len(res)) if "c" in flags else "\n".join(res)
        if name == "wc":
            if "-l" in a:
                return str(len(lines))
            return f"{len(lines)} {len(text.split())} {len(text)}"
        if name in ("head", "tail"):
            n = 10
            for i, x in enumerate(a):
                if x == "-n" and i + 1 < len(a) and a[i + 1].isdigit():
                    n = int(a[i + 1])
                elif x.startswith("-") and x[1:].isdigit():
                    n = int(x[1:])
            n = min(n, 200)
            if n == 0:
                return ""
            return "\n".join(lines[:n] if name == "head" else lines[-n:])
        if name == "sort":
            return "\n".join(sorted(lines, reverse="-r" in a))
        if name == "uniq":
            return "\n".join(l for i, l in enumerate(lines) if i == 0 or l != lines[i - 1])
        if name == "base64":
            if "-d" in a or "--decode" in a:
                try:
                    return base64.b64decode(text.strip())[:2000].decode("utf-8", "replace")
                except (binascii.Error, ValueError):
                    return "base64: invalid input"
            return base64.b64encode(text.encode()).decode()
        if name in ("bash", "sh", "python", "python3", "perl", "nc", "crontab"):
            return ""                              # piped into an interpreter: swallowed, never run
        return text

    # ---- file commands (these replace the older simple ones) ----
    def cmd_cd(self, a):
        target = self._resolve(a[0]) if a else self.home
        if target in self.fs:
            self.cwd = target
            return "", False
        if target in self.files:
            return f"bash: cd: {a[0]}: Not a directory", False
        return f"bash: cd: {a[0]}: No such file or directory", False

    def _fmt(self, base, names, long):
        names = sorted(names, key=lambda n: n.lower().lstrip("."))
        if not long:
            return "  ".join(names)
        rows = []
        for n in names:
            p = posixpath.normpath(posixpath.join(base, n))
            owner = self.user if p.startswith(self.home) else "root"
            if p in self.fs:
                perm, size, links = "drwxr-xr-x", 4096, 2
            else:
                perm = "-rwxr-xr-x" if p in self.exec else "-rw-r--r--"
                size, links = len(self.files.get(p, "x" * 1024)), 1
            rows.append(f"{perm} {links} {owner} {owner} {size:>5} Dec 15 10:42 {n}")
        return f"total {max(4, 4 * len(rows))}\n" + "\n".join(rows)

    def cmd_ls(self, a):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        paths = [x for x in a if not x.startswith("-")] or ["."]
        out = []
        for p in paths:
            t = self._resolve(p)
            if t in self.fs:
                names = list(self.fs[t])
                if "a" in flags:
                    names += [".", ".."]
                else:
                    names = [n for n in names if not n.startswith(".")]
                base = t
            elif t in self.files or self._exists(t):
                names, base = [posixpath.basename(t)], posixpath.dirname(t) or "/"
            else:
                out.append(f"ls: cannot access '{p}': No such file or directory")
                continue
            if len(paths) > 1:
                out.append(f"{p}:")
            out.append(self._fmt(base, names, "l" in flags))
        return "\n".join(out), False

    def cmd_cat(self, a):
        out = []
        for f in self._expand([x for x in a if not x.startswith("-")]):
            path = self._resolve(f)
            if path == "/etc/shadow":
                out.append(f"cat: {f}: Permission denied")
            elif path in self.fs:
                out.append(f"cat: {f}: Is a directory")
            elif path in self.files:
                out.append(self.files[path].rstrip("\n"))
            elif self._exists(path):
                out.append("")
            else:
                out.append(f"cat: {f}: No such file or directory")
        return "\n".join(out), False

    def cmd_echo(self, a):
        args, interpret = list(a), False
        while args and args[0] in ("-e", "-n", "-ne", "-en", "-E"):
            interpret = interpret or "e" in args.pop(0)
        text = " ".join(args)
        if interpret:
            text = text.replace("\\n", "\n").replace("\\t", "\t")
        return text, False

    def cmd_mkdir(self, a):
        parents = any(x in ("-p", "--parents") for x in a)
        out = []
        for d in [x for x in a if not x.startswith("-")]:
            path = self._resolve(d)
            if self._exists(path):
                if not parents:
                    out.append(f"mkdir: cannot create directory '{d}': File exists")
                continue
            if (posixpath.dirname(path) or "/") not in self.fs and not parents:
                out.append(f"mkdir: cannot create directory '{d}': No such file or directory")
                continue
            if not self._room():
                out.append(f"mkdir: cannot create directory '{d}': No space left on device")
                break
            chain, cur = [], path
            while cur not in self.fs and cur != "/":
                chain.append(cur)
                cur = posixpath.dirname(cur) or "/"
            for c in reversed(chain):
                self.fs[c] = []
                self._add_entry(c)
        return "\n".join(out), False

    def cmd_touch(self, a):
        out = []
        for f in [x for x in a if not x.startswith("-")]:
            path = self._resolve(f)
            if self._exists(path):
                continue
            if (posixpath.dirname(path) or "/") not in self.fs:
                out.append(f"touch: cannot touch '{f}': No such file or directory")
                continue
            if not self._room():
                out.append(f"touch: cannot touch '{f}': No space left on device")
                break
            self.files[path] = ""
            self._add_entry(path)
        return "\n".join(out), False

    def cmd_rm(self, a):
        flags = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
        rec, force = ("r" in flags or "R" in flags), "f" in flags
        out = []
        for f in self._expand([x for x in a if not x.startswith("-")]):
            path = self._resolve(f)
            if path == "/":
                if "--no-preserve-root" not in a:
                    out.append("rm: it is dangerous to operate recursively on '/'\n"
                               "rm: use --no-preserve-root to override this failsafe")
                continue
            if not self._exists(path):
                if not force:
                    out.append(f"rm: cannot remove '{f}': No such file or directory")
                continue
            if path in self.fs and not rec:
                out.append(f"rm: cannot remove '{f}': Is a directory")
                continue
            for p in [q for q in self.fs if q == path or q.startswith(path + "/")]:
                del self.fs[p]
            for p in [q for q in self.files if q == path or q.startswith(path + "/")]:
                del self.files[p]
            self.exec.discard(path)
            self._remove_entry(path)
        return "\n".join(out), False

    def _cp_mv(self, name, a):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        args = [x for x in a if not x.startswith("-")]
        if not args:
            return f"{name}: missing file operand", False
        if len(args) < 2:
            return f"{name}: missing destination file operand after '{args[0]}'", False
        *srcs, dst_arg = self._expand(args)
        dst = self._resolve(dst_arg)
        out = []
        for s in srcs:
            src = self._resolve(s)
            if not self._exists(src):
                out.append(f"{name}: cannot stat '{s}': No such file or directory")
                continue
            if name == "cp" and src in self.fs and "r" not in flags and "R" not in flags:
                out.append(f"cp: -r not specified; omitting directory '{s}'")
                continue
            target = posixpath.join(dst, posixpath.basename(src)) if dst in self.fs else dst
            if target == src or target.startswith(src + "/"):
                out.append(f"{name}: cannot copy or move '{s}' into itself")
                continue
            if (posixpath.dirname(target) or "/") not in self.fs:
                out.append(f"{name}: cannot create '{dst_arg}': No such file or directory")
                continue
            if not self._room():
                out.append(f"{name}: No space left on device")
                break
            self._transfer(src, target, move=(name == "mv"))
        return "\n".join(out), False

    def cmd_cp(self, a): return self._cp_mv("cp", a)
    def cmd_mv(self, a): return self._cp_mv("mv", a)

    def cmd_chmod(self, a):
        args = [x for x in a if x != "-R"]
        if len(args) < 2:
            return "chmod: missing operand", False
        mode, out = args[0], []
        for f in args[1:]:
            path = self._resolve(f)
            if not self._exists(path):
                out.append(f"chmod: cannot access '{f}': No such file or directory")
            elif mode.isdigit():
                (self.exec.add if any(int(c) & 1 for c in mode) else self.exec.discard)(path)
            elif "x" in mode and "+" in mode:
                self.exec.add(path)
            elif "x" in mode and "-" in mode:
                self.exec.discard(path)
        return "\n".join(out), False

    def _read_cmd(self, name, a):
        opts = [x for x in a if x.startswith("-") or x.isdigit()]
        files = [x for x in a if x not in opts]
        out = []
        for f in files:
            path = self._resolve(f)
            if path in self.fs:
                out.append(f"{name}: {f}: Is a directory")
            elif path not in self.files:
                out.append(f"{name}: {f}: No such file or directory")
            else:
                res = self._filter([name] + opts, self.files[path])
                out.append(res + (f" {f}" if name == "wc" else ""))
        return "\n".join(out), False

    def cmd_head(self, a): return self._read_cmd("head", a)
    def cmd_tail(self, a): return self._read_cmd("tail", a)
    def cmd_wc(self, a): return self._read_cmd("wc", a)

    def cmd_grep(self, a):
        opts = [x for x in a if x.startswith("-")]
        rest = [x for x in a if not x.startswith("-")]
        if len(rest) < 2:
            return "", False
        pat, files = rest[0], self._expand(rest[1:])
        out = []
        for f in files:
            path = self._resolve(f)
            if path not in self.files:
                out.append(f"grep: {f}: No such file or directory")
                continue
            for l in self._filter(["grep"] + opts + [pat], self.files[path]).splitlines():
                out.append(f"{f}:{l}" if len(files) > 1 else l)
        return "\n".join(out), False

    def cmd_find(self, a):
        args, start, name, typ = list(a), ".", None, None
        if args and not args[0].startswith("-"):
            start = args.pop(0)
        while args:
            f = args.pop(0)
            if f == "-name" and args:
                name = args.pop(0)
            elif f == "-type" and args:
                typ = args.pop(0)
            elif f == "-perm":
                return "/usr/bin/sudo\n/usr/bin/passwd\n/usr/bin/chsh\n/bin/su\n/bin/mount", False
        root = self._resolve(start)
        if not self._exists(root):
            return f"find: '{start}': No such file or directory", False
        found = []
        for p in sorted(set(self.fs) | set(self.files)):
            if p == root or p.startswith(root.rstrip("/") + "/"):
                isdir = p in self.fs
                if (typ == "d" and not isdir) or (typ == "f" and isdir):
                    continue
                if name and not fnmatch.fnmatch(posixpath.basename(p), name):
                    continue
                found.append(p)
        return "\n".join(found[:200]), False

    # ---- system information commands ----
    def cmd_history(self, a):
        return "\n".join(f"{i + 1:>5}  {c}" for i, c in enumerate(self.cmd_log[-50:])), False

    def cmd_env(self, a):
        return (f"USER={self.user}\nHOME={self.home}\nPWD={self.cwd}\nSHELL=/bin/bash\n"
                f"HOSTNAME={self.hostname}\nLANG=en_US.UTF-8\n"
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"), False
    cmd_printenv = cmd_env

    def cmd_w(self, a):
        return (" 10:42:17 up 23 days,  4:12,  1 user,  load average: 0.08, 0.03, 0.01\n"
                "USER     TTY      FROM             LOGIN@   IDLE WHAT\n"
                f"{self.user:<8} pts/0    10.0.2.2         10:40    0.00s w"), False

    def cmd_crontab(self, a):
        if "-l" in a:
            return f"no crontab for {self.user}", False
        return "", False

    def cmd_which(self, a):
        found = [f"/usr/bin/{x}" for x in a
                 if hasattr(self, f"cmd_{x}") and x not in ("nmap", "hydra")]
        return "\n".join(found), False

    def cmd_sudo(self, a):
        if not a:
            return "usage: sudo -h | -K | -k | -V", False
        if a[0] == "-l":
            return (f"User {self.user} may run the following commands on {self.hostname}:\n"
                    "    (ALL : ALL) ALL"), False
        return self._dispatch(a)

    def cmd_bash(self, a):
        if "-c" in a and a.index("-c") + 1 < len(a):
            return self.run(a[a.index("-c") + 1])
        files = [x for x in a if not x.startswith("-")]
        if files and not self._exists(self._resolve(files[0])):
            return f"bash: {files[0]}: No such file or directory", False
        return "", False                           # scripts are never executed
    cmd_sh = cmd_bash

    def cmd_ps(self, a):
        if any(x in ("aux", "-ef", "-aux", "auxf") for x in a):
            return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                    "root           1  0.0  0.3 168940 11852 ?        Ss   Nov22   0:07 /sbin/init\n"
                    "root         512  0.0  0.2  72308  6504 ?        Ss   Nov22   0:00 /usr/sbin/sshd -D\n"
                    "www-data     733  0.0  0.4 142136 15340 ?        S    Nov22   0:11 /usr/sbin/lighttpd -D -f /etc/lighttpd/lighttpd.conf\n"
                    f"{self.user:<8}     812  0.0  0.1  10072  5100 pts/0    Ss   10:40   0:00 -bash\n"
                    f"{self.user:<8}     977  0.0  0.1  11492  3304 pts/0    R+   10:42   0:00 ps aux"), False
        return ("  PID TTY          TIME CMD\n"
                "  812 pts/0    00:00:00 bash\n"
                "  977 pts/0    00:00:00 ps"), False

    # ---- anti-detection: consistent system identity ----
    def cmd_uname(self, a):
        k = "5.4.0-150-generic"
        if "-r" in a:
            return k, False
        if "-m" in a or "-p" in a:
            return "x86_64", False
        if "-n" in a:
            return self.hostname, False
        if "-s" in a:
            return "Linux", False
        if "-a" in a:
            return f"Linux {self.hostname} {k} #167-Ubuntu SMP Mon May 15 17:35:05 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux", False
        return "Linux", False

    def cmd_date(self, a):
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).strftime("%a %b %e %H:%M:%S UTC %Y"), False

    def cmd_lsb_release(self, a):
        return ("No LSB modules are available.\nDistributor ID:\tUbuntu\n"
                "Description:\tUbuntu 20.04.6 LTS\nRelease:\t20.04\nCodename:\tfocal"), False

    def cmd_systemd_detect_virt(self, a):
        return "kvm", False

    # ---- Phase 5c: more static commands (less LLM, more consistency) ----
    def _now(self, fmt):
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).strftime(fmt)

    def _init_extra2(self):
        self.files["/var/log/auth.log"] = (
            "Dec 15 10:39:58 srv-backup01 sshd[2211]: Accepted password for admin from 10.0.2.2 port 51022 ssh2\n"
            "Dec 15 10:39:58 srv-backup01 sshd[2211]: pam_unix(sshd:session): session opened for user admin\n"
            "Dec 15 10:41:02 srv-backup01 sudo: admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/apt update")
        self.files["/root/.bash_history"] = "ls\ncd /var/www\nsystemctl status ssh\ntail /var/log/auth.log\nexit"
        self.fs["/var/log"] = ["auth.log", "syslog"]
        self.files["/var/log/syslog"] = "Dec 15 10:30:01 srv-backup01 CRON[1892]: (root) CMD (/usr/local/bin/backup.sh)"

    def cmd_uptime(self, a):
        return f" {self._now('%H:%M:%S')} up 23 days,  4:12,  1 user,  load average: 0.08, 0.03, 0.01", False

    def cmd_ip(self, a):
        if a and a[0] in ("r", "route"):
            return ("default via 10.0.2.2 dev eth0 proto dhcp metric 100\n"
                    "10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15 metric 100"), False
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                "    inet 127.0.0.1/8 scope host lo\n"
                "       valid_lft forever preferred_lft forever\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n"
                "    link/ether 52:54:00:4a:1b:7c brd ff:ff:ff:ff:ff:ff\n"
                "    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic eth0\n"
                "       valid_lft 86213sec preferred_lft 86213sec"), False

    def cmd_top(self, a):
        return (f"top - {self._now('%H:%M:%S')} up 23 days,  4:12,  1 user,  load average: 0.08, 0.03, 0.01\n"
                "Tasks:  98 total,   1 running,  97 sleeping,   0 stopped,   0 zombie\n"
                "%Cpu(s):  0.3 us,  0.2 sy,  0.0 ni, 99.5 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n"
                "MiB Mem :   3935.0 total,   1530.0 free,   1204.0 used,   1200.0 buff/cache\n"
                "MiB Swap:   2047.0 total,   2047.0 free,      0.0 used.   2480.0 avail Mem\n\n"
                "  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
                "    1 root      20   0  168940  11852   8300 S   0.0   0.3   0:07.12 systemd\n"
                "  512 root      20   0   72308   6504   5640 S   0.0   0.2   0:00.45 sshd\n"
                "  733 www-data  20   0  142136  15340  10200 S   0.0   0.4   0:11.80 lighttpd"), False

    def cmd_lscpu(self, a):
        return ("Architecture:        x86_64\nCPU op-mode(s):      32-bit, 64-bit\nCPU(s):              2\n"
                "Model name:          Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\nCPU MHz:             2399.998\n"
                "L3 cache:            35840K"), False

    def cmd_lsblk(self, a):
        return ("NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT\n"
                "sda      8:0    0   41G  0 disk\n"
                "|-sda1   8:1    0   40G  0 part /\n"
                "`-sda2   8:2    0  477M  0 part /boot"), False

    def cmd_last(self, a):
        return (f"{self.user:<8} pts/0        10.0.2.2         Tue Dec 15 10:40   still logged in\n"
                "root     pts/0        10.0.2.2         Mon Dec 14 21:03 - 21:47  (00:43)\n"
                "reboot   system boot  5.4.0-150-generic Mon Nov 23 06:30   still running\n\n"
                "wtmp begins Mon Nov 23 06:30:12 2026"), False

    def cmd_who(self, a):
        return f"{self.user:<8} pts/0        {self._now('%Y-%m-%d')} 10:40 (10.0.2.2)", False

    def cmd_apt(self, a):
        acts = [x for x in a if not x.startswith("-")]
        if not acts:
            return "apt 2.0.9 (amd64)\nUsage: apt [options] command", False
        if acts[0] == "update":
            return ("Hit:1 http://archive.ubuntu.com/ubuntu focal InRelease\n"
                    "Get:2 http://archive.ubuntu.com/ubuntu focal-updates InRelease [114 kB]\n"
                    "Hit:3 http://archive.ubuntu.com/ubuntu focal-backports InRelease\n"
                    "Get:4 http://security.ubuntu.com/ubuntu focal-security InRelease [114 kB]\n"
                    "Fetched 228 kB in 1s (221 kB/s)\nReading package lists... Done\n"
                    "Building dependency tree\nReading state information... Done\nAll packages are up to date."), False
        if acts[0] in ("install", "remove", "purge"):
            if len(acts) < 2:
                return "E: No packages specified", False
            return ("Reading package lists... Done\nBuilding dependency tree\n"
                    f"Reading state information... Done\nE: Unable to locate package {acts[1]}"), False
        return "", False
    cmd_apt_get = cmd_apt

    def cmd_systemctl(self, a):
        acts = [x for x in a if not x.startswith("-")]
        if len(acts) >= 2 and acts[0] == "status":
            svc = acts[1].replace(".service", "")
            names = {"ssh": "OpenBSD Secure Shell server", "sshd": "OpenBSD Secure Shell server",
                     "lighttpd": "Lighttpd Daemon", "cron": "Regular background program processing daemon"}
            if svc not in names:
                return f"Unit {svc}.service could not be found.", False
            return (f"* {svc}.service - {names[svc]}\n"
                    f"     Loaded: loaded (/lib/systemd/system/{svc}.service; enabled; vendor preset: enabled)\n"
                    "     Active: active (running) since Mon 2026-11-23 06:30:41 UTC; 3 weeks 2 days ago"), False
        return "", False

    def cmd_service(self, a):
        if len(a) >= 2 and a[1] == "status":
            return self.cmd_systemctl(["status", a[0]])
        return "", False

    def cmd_ping(self, a):
        hosts = [x for x in a if not x.startswith("-") and not x.isdigit()]
        if not hosts:
            return "ping: usage error: Destination address required", False
        n = 4
        if "-c" in a and a.index("-c") + 1 < len(a) and a[a.index("-c") + 1].isdigit():
            n = min(int(a[a.index("-c") + 1]), 5)
        h = hosts[-1]
        ip = h if re.fullmatch(r"[\d.]+", h) else "93.184.216.34"
        lines = [f"PING {h} ({ip}) 56(84) bytes of data."]
        lines += [f"64 bytes from {ip}: icmp_seq={i + 1} ttl=56 time={11.2 + i * 0.4:.1f} ms" for i in range(n)]
        lines += [f"\n--- {h} ping statistics ---",
                  f"{n} packets transmitted, {n} received, 0% packet loss, time {n * 1001}ms",
                  "rtt min/avg/max/mdev = 11.200/11.900/12.400/0.450 ms"]
        return "\n".join(lines), False

    def cmd_wget(self, a):
        from urllib.parse import urlparse
        urls = [x for x in a if "://" in x] or [x for x in a if not x.startswith("-") and "." in x]
        if not urls:
            return "wget: missing URL\nUsage: wget [OPTION]... [URL]...", False
        u = urls[0]
        host = urlparse(u if "://" in u else "http://" + u).hostname or u
        return (f"--{self._now('%Y-%m-%d %H:%M:%S')}--  {u}\n"
                f"Resolving {host} ({host})... failed: Temporary failure in name resolution.\n"
                f"wget: unable to resolve host address '{host}'"), False

    def cmd_curl(self, a):
        from urllib.parse import urlparse
        urls = [x for x in a if not x.startswith("-") and ("://" in x or "." in x)]
        if not urls:
            return "curl: try 'curl --help' for more information", False
        u = urls[0]
        host = urlparse(u if "://" in u else "http://" + u).hostname or u
        return f"curl: (6) Could not resolve host: {host}", False

    def cmd_scp(self, a):
        return "scp: Permission denied", False

    def cmd_sftp(self, a):
        return "Connection closed", False

    def cmd_su(self, a):
        return "su: Authentication failure", False

    def cmd_ssh(self, a):
        return "ssh: connect to host port 22: Connection timed out", False

    def cmd_mysql(self, a):
        return "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: NO)", False

    def cmd_python3(self, a):
        return ("Python 3.8.10", False) if "--version" in a or "-V" in a else ("", False)
    cmd_python = cmd_python3

    def cmd_useradd(self, a): return "", False
    cmd_adduser = cmd_useradd

    def cmd_gcc(self, a): return "bash: gcc: command not found", False
    def cmd_docker(self, a): return "bash: docker: command not found", False
    def cmd_nc(self, a): return "bash: nc: command not found", False
    def cmd_tftp(self, a): return "bash: tftp: command not found", False

    # ---- Phase 3: unknown commands are answered by the local LLM ----
    def _unknown(self, line, cmd):
        fallback = f"bash: {cmd}: command not found"
        if cmd in SILENT_OK:
            return ""                            # succeeds silently, like a real shell
        if not AI_ENABLED:
            return fallback
        out = ai_reply(self.hostname, self.user, self.cwd, self.os_banner, self.history, line)
        if out is None:
            return fallback                      # guardrail rejected / timeout / error
        self.history = (self.history + [(line, out)])[-6:]
        return out
