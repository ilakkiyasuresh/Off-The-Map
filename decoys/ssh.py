"""Decoy #3: fake SSH server with an emulated shell.

Nothing the attacker types is ever executed. Commands are parsed by a Python interpreter over an
in-memory filesystem (fakefs.py). Every command is reported to the engine with its output, and
the shell grows bait ("breadcrumbs") that matches what the attacker is hunting for.
"""
import asyncio
import logging
import os
import posixpath
import random
import re
import shlex
import socket
import time

import asyncssh

import bait
import persona
from client import emit, emit_wait, improvise, mint_token
from fakefs import HOSTNAME, FakeFS

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logging.getLogger("asyncssh").setLevel(logging.WARNING)
log = logging.getLogger("otm.ssh")

DECOY = "ssh"
PORT = int(os.environ.get("SSH_PORT", 2222))
TRUST_PROXY = os.environ.get("OTM_PROXY_PROTOCOL", "1") == "1"
VALID = {"deploy": {"D3ploy!2024"}, "root": {"root", "toor", "123456"}, "admin": {"admin"}}
CONN_META: dict = {}
KNOWN_SPECIAL = {"python", "python3", "perl", "php", "ruby", "node", "gcc", "cc", "make", "vi", "vim", "nano", "emacs", "top", "htop"}
SEARCH_VERBS = {"grep", "egrep", "fgrep", "find", "locate", "rg", "ag", "ls", "history", "aws", "s3cmd", "env", "printenv", "cat"}


class DecoyServer(asyncssh.SSHServer):
    def __init__(self, real_ip: str):
        self.ip = real_ip
        self.conn = None

    def connection_made(self, conn):
        self.conn = conn
        CONN_META[conn] = {"ip": self.ip, "fp": None, "user": None, "announced": False}

    def connection_lost(self, exc):
        CONN_META.pop(self.conn, None)

    def begin_auth(self, username):
        meta = CONN_META.get(self.conn, {})
        if not meta.get("announced"):  # client banner is known once auth starts
            ver = self.conn.get_extra_info("client_version") or "unknown"
            meta.update(fp=f"ssh:{ver}", announced=True)
            emit(DECOY, self.ip, "ssh_connect", {"client_version": ver}, meta["fp"])
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        meta = CONN_META.get(self.conn, {})
        ok = password in VALID.get(username, ()) or username.startswith("svc_backup_")
        emit(DECOY, self.ip, "auth_success" if ok else "auth_fail",
             {"username": username, "password": password, "method": "password"}, meta.get("fp"))
        if ok:
            meta["user"] = username
        return ok


class Shell:
    def __init__(self, user: str, ip: str, fp: str):
        self.user = user
        self.ip = ip
        self.fp = fp
        self.fs = FakeFS()
        self.home = "/root" if user == "root" else f"/home/{'deploy' if user not in ('root',) else user}"
        self.cwd = self.home
        self.history = []
        self.planted = set()
        self.env = {"HOME": self.home, "USER": user, "SHELL": "/bin/bash", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "LANG": "C.UTF-8", "PWD": self.cwd, "HOSTNAME": HOSTNAME}
        self.started = time.time()
        self.improv = {}  # command -> output improvised by Gemini (via the engine)
        self.transcript = []  # (cmd, output) so Gemini keeps this session consistent
        self.sid = f"{ip}-{int(self.started * 1000)}"

    def unknown_parts(self, line: str) -> list:
        """Simple commands in this line that the emulator has no handler for."""
        out = []
        for seg in re.split(r"\s*(?:;|&&|\|\||\|)\s*", line.strip()):
            seg = re.sub(r"\s*>>?\s*\S+\s*$", "", seg).strip()
            try:
                argv = shlex.split(seg)
            except ValueError:
                continue
            if not argv or argv[0].startswith(("./", "/")) or "=" in argv[0]:
                continue
            name = argv[0]
            if name in KNOWN_SPECIAL or hasattr(self, "c_" + name.replace("-", "_").replace(".", "_")):
                continue
            out.append(seg)
        return out

    # ------------------------------------------------------------------ helpers
    def prompt(self):
        d = self.cwd.replace(self.home, "~", 1) if self.cwd.startswith(self.home) else self.cwd
        return f"{self.user}@{HOSTNAME}:{d}{'#' if self.user == 'root' else '$'} "

    def p(self, path):
        return self.fs.resolve(self.cwd, path, self.home)

    def ls_line(self, path, name):
        isdir = self.fs.isdir(path)
        perm = "drwxr-xr-x" if isdir else ("-rwxr-xr-x" if name.endswith(".sh") else "-rw-r--r--")
        owner = "root" if not path.startswith("/home/deploy") else "deploy"
        if path.startswith("/home/deploy/.aws") or path.endswith((".txt", "credentials")) and "/." in path:
            perm = "-rw-------" if not isdir else "drwx------"
        for home in ("priya", "arjun", "backup_svc", "ubuntu"):
            if path == f"/home/{home}" or path.startswith(f"/home/{home}/"):
                owner, perm = home, ("drwxr-x---" if isdir else perm)
        if path.startswith("/var/log/") and path in self.fs.files and path.count("/") == 3 and self.fs.denied(path, "nobody"):
            owner = "syslog" if not isdir else "root"
            perm = "-rw-r-----" if not isdir else "drwxr-x---"
        return f"{perm} 1 {owner:6} {owner:6} {self.fs.size(path):>8} {self.fs.mtime(path)} {name}"

    # ------------------------------------------------------------------ dispatcher
    def run_line(self, line: str) -> str:
        """Run one command line. Supports ;, &&, || and simple pipes into grep/head/tail/wc."""
        out = []
        for seg in re.split(r"\s*(?:;|&&|\|\|)\s*", line.strip()):
            if seg:
                out.append(self.run_pipeline(seg))
        return "".join(out)

    def run_pipeline(self, seg: str) -> str:
        parts = [p.strip() for p in seg.split("|")]
        text = None
        for part in parts:
            text = self.run_one(part, stdin=text)
        return text or ""

    def run_one(self, cmd: str, stdin=None) -> str:
        redirect = None
        m = re.match(r"^(.*?)\s*(>>?)\s*(\S+)\s*$", cmd)
        if m and not cmd.startswith(("awk", "sed")):
            cmd, redirect = m.group(1), (m.group(2), m.group(3))
        try:
            argv = shlex.split(cmd)
        except ValueError:
            return "bash: syntax error: unexpected end of file\n"
        if not argv:
            return ""
        name, args = argv[0], argv[1:]
        fn = getattr(self, "c_" + name.replace("-", "_").replace(".", "_"), None)
        if name in ("python", "python3", "perl", "php", "ruby", "node", "gcc", "cc", "make"):
            out = f"bash: /usr/bin/{name}: Permission denied\n"
        elif name in ("vi", "vim", "nano", "emacs", "less", "more", "top", "htop") and name not in ("less", "more"):
            out = "Error opening terminal: xterm-256color.\n"
        elif fn:
            try:
                out = fn(args, stdin)
            except Exception:  # an emulator bug must never show a Python traceback
                out = f"{name}: unexpected error\n"
        elif cmd.strip() in self.improv:  # written by Gemini for a command we don't emulate
            out = self.improv[cmd.strip()]
        else:
            out = f"-bash: {name}: command not found\n" if not name.startswith(("./", "/")) else f"bash: {name}: Permission denied\n"
        if redirect:
            path = self.p(redirect[1])
            if self.fs.denied(path, self.user) or not self.fs.write(path, out, append=redirect[0] == ">>"):
                return f"bash: {redirect[1]}: Permission denied\n"
            return ""
        return out

    # ------------------------------------------------------------------ commands
    def c_pwd(self, a, i):
        return self.cwd + "\n"

    def c_cd(self, a, i):
        t = self.p(a[0]) if a else self.home
        if self.fs.denied(t, self.user):
            return f"-bash: cd: {a[0]}: Permission denied\n"
        if not self.fs.exists(t):
            return f"-bash: cd: {a[0]}: No such file or directory\n"
        if not self.fs.isdir(t):
            return f"-bash: cd: {a[0]}: Not a directory\n"
        self.cwd = t
        self.env["PWD"] = t
        return ""

    def c_ls(self, a, i):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        targets = [x for x in a if not x.startswith("-")] or ["."]
        out = []
        for t in targets:
            path = self.p(t)
            if self.fs.denied(path, self.user):
                out.append(f"ls: cannot open directory '{t}': Permission denied\n")
                continue
            if not self.fs.exists(path):
                out.append(f"ls: cannot access '{t}': No such file or directory\n")
                continue
            if not self.fs.isdir(path):
                out.append((self.ls_line(path, t) if "l" in flags else t) + "\n")
                continue
            names = self.fs.children(path)
            if "a" not in flags and "A" not in flags:
                names = [n for n in names if not n.startswith(".")]
            if len(targets) > 1:
                out.append(f"{t}:\n")
            if "l" in flags:
                lines = [f"total {max(4, len(names) * 4)}"]
                if "a" in flags:
                    lines += [self.ls_line(path, "."), self.ls_line(posixpath.dirname(path) or "/", "..")]
                lines += [self.ls_line(posixpath.join(path, n), n) for n in names]
                out.append("\n".join(lines) + "\n")
            elif names:
                out.append("  ".join(names) + "\n")
        return "".join(out)

    def c_ll(self, a, i):
        return self.c_ls(["-alF"] + a, i)
    c_dir = c_ls

    def _read(self, t):
        path = self.p(t)
        if self.fs.denied(path, self.user):
            return None, f"{t}: Permission denied\n"
        if not self.fs.exists(path):
            return None, f"{t}: No such file or directory\n"
        if self.fs.isdir(path):
            return None, f"{t}: Is a directory\n"
        return self.fs.read(path), None

    def c_cat(self, a, i):
        files = [x for x in a if not x.startswith("-")]
        if not files:
            return i or ""
        out = []
        for t in files:
            data, err = self._read(t)
            out.append(f"cat: {err}" if err else data)
        return "".join(out)

    def _headtail(self, a, i, head):
        n = 10
        files = []
        it = iter(a)
        for x in it:
            if x == "-n":
                n = int(next(it, "10"))
            elif re.match(r"^-\d+$", x):
                n = int(x[1:])
            elif not x.startswith("-"):
                files.append(x)
        text = i or ""
        if files:
            text, err = self._read(files[0])
            if err:
                return ("head: " if head else "tail: ") + "cannot open '" + err.split(":")[0] + "' for reading: " + err.split(": ", 1)[1]
        lines = text.splitlines(True)
        return "".join(lines[:n] if head else lines[-n:])

    def c_head(self, a, i):
        return self._headtail(a, i, True)

    def c_tail(self, a, i):
        return self._headtail(a, i, False)

    def c_wc(self, a, i):
        files = [x for x in a if not x.startswith("-")]
        text = i or ""
        if files:
            text, err = self._read(files[0])
            if err:
                return "wc: " + err
        if "-l" in a:
            return f"{text.count(chr(10))}{' ' + files[0] if files else ''}\n"
        return f" {text.count(chr(10))}  {len(text.split())} {len(text)}{' ' + files[0] if files else ''}\n"

    def c_grep(self, a, i):
        flags = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
        rest = [x for x in a if not x.startswith("-")]
        if not rest:
            return "Usage: grep [OPTION]... PATTERNS [FILE]...\n"
        pat, targets = rest[0], rest[1:]
        try:
            rx = re.compile(pat, re.I if "i" in flags else 0)
        except re.error:
            rx = re.compile(re.escape(pat), re.I if "i" in flags else 0)
        out = []
        if not targets and i is not None:
            return "".join(ln for ln in i.splitlines(True) if bool(rx.search(ln)) != ("v" in flags))
        recursive = "r" in flags or "R" in flags
        for t in targets or ["."]:
            root = self.p(t)
            paths = self.fs.walk(root) if recursive and self.fs.isdir(root) else [root]
            for path in paths:
                if self.fs.isdir(path):
                    if not recursive:
                        out.append(f"grep: {t}: Is a directory\n")
                    continue
                if self.fs.denied(path, self.user):
                    out.append(f"grep: {path}: Permission denied\n")
                    continue
                data = self.fs.read(path)
                if data is None:
                    out.append(f"grep: {t}: No such file or directory\n")
                    continue
                shown = path if t.startswith("/") else posixpath.relpath(path, self.cwd)
                for line in data.splitlines():
                    if rx.search(line):
                        if "l" in flags:
                            out.append(shown + "\n")
                            break
                        out.append((f"{shown}:" if recursive or len(targets) > 1 else "") + line + "\n")
        return "".join(out)

    c_egrep = c_grep

    def c_find(self, a, i):
        root = a[0] if a and not a[0].startswith("-") else "."
        name_pat = None
        if "-name" in a or "-iname" in a:
            k = a.index("-name") if "-name" in a else a.index("-iname")
            if k + 1 < len(a):
                name_pat = a[k + 1]
        rp = self.p(root)
        out = []
        import fnmatch
        for path in self.fs.walk(rp):
            if self.fs.denied(path, self.user):
                if path in ("/root", "/home/ubuntu"):
                    out.append(f"find: '{path}': Permission denied\n")
                continue
            if name_pat and not fnmatch.fnmatch(posixpath.basename(path).lower() if "-iname" in a else posixpath.basename(path),
                                                name_pat.lower() if "-iname" in a else name_pat):
                continue
            shown = path if root.startswith("/") else ("." + path[len(rp):] if path != rp else ".")
            out.append(shown + "\n")
        return "".join(out[:400])

    def c_echo(self, a, i):
        s = " ".join(a)
        s = re.sub(r"\$(\w+)", lambda m: self.env.get(m.group(1), ""), s)
        return s + "\n"

    def c_touch(self, a, i):
        for t in a:
            p = self.p(t)
            if not self.fs.exists(p) and (self.fs.denied(p, self.user) or not self.fs.write(p, "")):
                return f"touch: cannot touch '{t}': Permission denied\n"
        return ""

    def c_mkdir(self, a, i):
        for t in [x for x in a if not x.startswith("-")]:
            p = self.p(t)
            if self.fs.denied(p, self.user) or not self.fs.mkdir(p):
                return f"mkdir: cannot create directory '{t}': {'File exists' if self.fs.exists(p) else 'Permission denied'}\n"
        return ""

    def c_rm(self, a, i):
        targets = [x for x in a if not x.startswith("-")]
        for t in targets:
            p = self.p(t)
            if p == "/":
                return "rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n"
            if not p.startswith(self.home) and p != "/tmp" and not p.startswith("/tmp/"):
                return f"rm: cannot remove '{t}': Permission denied\n"
            if not self.fs.remove(p):
                return f"rm: cannot remove '{t}': No such file or directory\n"
        return ""

    def c_cp(self, a, i):
        files = [x for x in a if not x.startswith("-")]
        if len(files) < 2:
            return "cp: missing destination file operand\n"
        data, err = self._read(files[0])
        if err:
            return "cp: cannot stat " + err
        dst = self.p(files[1])
        if self.fs.isdir(dst):
            dst = posixpath.join(dst, posixpath.basename(files[0]))
        if self.fs.denied(dst, self.user) or not self.fs.write(dst, data):
            return f"cp: cannot create regular file '{files[1]}': Permission denied\n"
        return ""

    def c_mv(self, a, i):
        out = self.c_cp(a, i)
        if not out:
            self.fs.remove(self.p([x for x in a if not x.startswith("-")][0]))
        return out.replace("cp:", "mv:")

    def c_chmod(self, a, i):
        return "" if len(a) >= 2 else "chmod: missing operand\n"

    def c_file(self, a, i):
        out = []
        for t in a:
            p = self.p(t)
            kind = "directory" if self.fs.isdir(p) else ("gzip compressed data, from Unix" if t.endswith(".gz") else
                                                         "Bourne-Again shell script, ASCII text executable" if t.endswith(".sh") else "ASCII text")
            out.append(f"{t}: {kind if self.fs.exists(p) else 'cannot open (No such file or directory)'}\n")
        return "".join(out)

    def c_stat(self, a, i):
        p = self.p(a[0]) if a else self.cwd
        if not self.fs.exists(p):
            return f"stat: cannot statx '{a[0] if a else ''}': No such file or directory\n"
        return f"  File: {a[0] if a else '.'}\n  Size: {self.fs.size(p)}\tBlocks: 8\tIO Block: 4096\nModify: 2024-11-28 02:14:07.000000000 +0000\n"

    def c_whoami(self, a, i):
        return self.user + "\n"

    def c_id(self, a, i):
        if self.user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\n"
        return f"uid=1001({self.user}) gid=1001({self.user}) groups=1001({self.user}),999(docker)\n"

    def c_groups(self, a, i):
        return f"{self.user} docker\n"

    def c_hostname(self, a, i):
        return "10.0.4.21\n" if "-I" in a else HOSTNAME + "\n"

    def c_uname(self, a, i):
        if "-a" in a:
            return f"Linux {HOSTNAME} 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n"
        if "-r" in a:
            return "5.15.0-91-generic\n"
        return "Linux\n"

    def c_uptime(self, a, i):
        return " 14:02:11 up 41 days,  3:17,  2 users,  load average: 0.21, 0.18, 0.12\n"

    def c_w(self, a, i):
        return (" 14:02:11 up 41 days,  3:17,  2 users,  load average: 0.21, 0.18, 0.12\n"
                "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                "priya    pts/1    10.0.9.44        11:48    2:13m  0.09s  0.09s mysql -u priya -p acme_prod\n"
                f"{self.user:8} pts/0    {self.ip:16} 14:01    0.00s  0.02s  0.00s w\n")

    def c_who(self, a, i):
        return (f"priya    pts/1        2024-12-04 11:48 (10.0.9.44)\n"
                f"{self.user}   pts/0        2024-12-04 14:01 ({self.ip})\n")

    def c_last(self, a, i):
        return (f"{self.user:8} pts/0        {self.ip:16} Wed Dec  4 14:01   still logged in\n"
                "priya    pts/1        10.0.9.44        Wed Dec  4 11:48   still logged in\n"
                "deploy   pts/0        10.0.4.12        Wed Dec  4 02:00 - 02:08  (00:07)\n"
                "arjun    pts/2        10.0.9.61        Tue Dec  3 19:12 - 20:40  (01:28)\n"
                "deploy   pts/0        10.0.4.12        Tue Dec  3 18:30 - 18:43  (00:13)\n"
                "priya    pts/1        10.0.9.44        Tue Dec  3 10:05 - 17:51  (07:46)\n"
                "deploy   pts/0        10.0.4.12        Tue Dec  3 02:00 - 02:08  (00:07)\n"
                "arjun    pts/2        10.0.9.61        Mon Dec  2 22:47 - 23:02  (00:15)\n"
                "ubuntu   pts/1        10.0.9.44        Mon Nov 25 11:02 - 11:40  (00:38)\n"
                "reboot   system boot  5.15.0-91-generi Thu Oct 24 09:15   still running\n"
                "\nwtmp begins Fri Nov  1 00:00:01 2024\n")

    def c_ps(self, a, i):
        return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root           1  0.0  0.2 167744 11880 ?        Ss   Oct24   1:12 /sbin/init\n"
                "root         612  0.0  0.1  15432  7512 ?        Ss   Oct24   0:00 sshd: /usr/sbin/sshd -D\n"
                "mysql        844  1.2 12.4 2481152 498312 ?      Ssl  Oct24 712:44 /usr/sbin/mysqld\n"
                "root         901  0.0  0.9 1351712 37744 ?       Ssl  Oct24  21:03 /usr/bin/containerd\n"
                "www-data    1422  0.1  0.6  56320 25088 ?        S    Oct24  44:10 nginx: worker process\n"
                f"{self.user:<10} 31337  0.0  0.1   8708  5400 pts/0    Ss   14:01   0:00 -bash\n"
                f"{self.user:<10} 31390  0.0  0.0  10072  3260 pts/0    R+   14:02   0:00 ps {' '.join(a)}\n")

    def c_ifconfig(self, a, i):
        return ("eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.4.21  netmask 255.255.255.0  broadcast 10.0.4.255\n"
                "        ether 02:42:0a:00:04:15  txqueuelen 0  (Ethernet)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n")

    def c_ip(self, a, i):
        if a and a[0] in ("r", "route"):
            return "default via 10.0.4.1 dev eth0 proto static\n10.0.4.0/24 dev eth0 proto kernel scope link src 10.0.4.21\n"
        return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 10.0.4.21/24 brd 10.0.4.255 scope global eth0\n")

    def c_netstat(self, a, i):
        return ("Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State\n"
                "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\ntcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN\n"
                "tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN\ntcp        0      0 127.0.0.1:6379          0.0.0.0:*               LISTEN\n")

    c_ss = c_netstat

    def c_df(self, a, i):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n/dev/nvme0n1p1  194G  141G   53G  73% /\n"
                "tmpfs           3.9G     0  3.9G   0% /dev/shm\n/dev/nvme1n1    500G  412G   88G  83% /var/lib/mysql\n")

    def c_free(self, a, i):
        return ("               total        used        free      shared  buff/cache   available\n"
                "Mem:         7.7Gi       5.1Gi       312Mi        12Mi       2.3Gi       2.3Gi\nSwap:           0B          0B          0B\n")

    def c_env(self, a, i):
        return "".join(f"{k}={v}\n" for k, v in self.env.items())

    c_printenv = c_env

    def c_export(self, a, i):
        for x in a:
            if "=" in x:
                k, v = x.split("=", 1)
                self.env[k] = v
        return ""

    def c_date(self, a, i):
        return time.strftime("%a %b %e %H:%M:%S UTC %Y", time.gmtime()) + "\n"

    def c_history(self, a, i):
        if "-c" in a:
            self.history.clear()
            return ""
        base = (self.fs.read(self.home + "/.bash_history") or "").splitlines()
        return "".join(f"{n:5}  {c}\n" for n, c in enumerate(base + self.history, 1))

    def c_crontab(self, a, i):
        if "-l" not in a:
            return "crontab: usage error: file name must be specified for replace\n" if not a else ""
        return ("# Edit this file to introduce tasks to be run by cron.\n#\n# m h  dom mon dow   command\n"
                "0 2 * * * /home/deploy/scripts/backup.sh >/dev/null 2>&1\n"
                "*/15 * * * * /usr/bin/docker system prune -f --filter 'until=72h' >/dev/null 2>&1\n"
                "30 7 * * 1 /home/deploy/scripts/report_disk.sh | mail -s 'ops-db disk' ops@acmecorp.io\n")

    def c_which(self, a, i):
        known = {"ls", "cat", "grep", "find", "python3", "perl", "mysql", "curl", "wget", "bash", "sh", "docker", "aws"}
        return "".join(f"/usr/bin/{x}\n" for x in a if x in known)

    def c_whereis(self, a, i):
        return "".join(f"{x}: /usr/bin/{x}\n" for x in a)

    def c_clear(self, a, i):
        return "\x1b[H\x1b[2J"

    def c_sudo(self, a, i):
        return "SUDO_PROMPT"  # handled interactively by the session loop

    def c_su(self, a, i):
        return "SU_PROMPT"

    def c_wget(self, a, i):
        url = next((x for x in a if not x.startswith("-")), "")
        host = re.sub(r"^\w+://", "", url).split("/")[0] or url
        return (f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {url}\nResolving {host} ({host})... "
                f"failed: Temporary failure in name resolution.\nwget: unable to resolve host address '{host}'\n")

    def c_curl(self, a, i):
        url = next((x for x in a if not x.startswith("-")), "")
        host = re.sub(r"^\w+://", "", url).split("/")[0] or url
        return f"curl: (6) Could not resolve host: {host}\n"

    def c_ping(self, a, i):
        host = next((x for x in a if not x.startswith("-")), "")
        return f"ping: {host}: Temporary failure in name resolution\n"

    def c_ssh(self, a, i):
        host = next((x for x in a if not x.startswith("-")), "")
        return f"ssh: connect to host {host.split('@')[-1]} port 22: Network is unreachable\n"

    c_scp = c_ssh

    def c_nc(self, a, i):
        return "nc: getaddrinfo for host: Temporary failure in name resolution\n"

    c_ncat = c_nc

    def c_mysql(self, a, i):
        return "ERROR 1045 (28000): Access denied for user 'deploy'@'localhost' (using password: NO)\n"

    c_mysqldump = c_mysql

    def c_aws(self, a, i):
        return "Unable to locate credentials. You can configure credentials by running \"aws configure\".\n"

    def c_docker(self, a, i):
        return "permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock\n"

    def c_apt(self, a, i):
        return "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"

    c_apt_get = c_apt

    def c_systemctl(self, a, i):
        return "Failed to connect to bus: Permission denied\n"

    def c_tar(self, a, i):
        return "tar: Cowardly refusing to create an empty archive\n" if not a else ""

    c_zip = c_tar

    def c_base64(self, a, i):
        import base64 as b64
        data = i or ""
        files = [x for x in a if not x.startswith("-")]
        if files:
            data, err = self._read(files[0])
            if err:
                return "base64: " + err
        return b64.b64encode((data or "").encode()).decode() + "\n"

    def c_true(self, a, i):
        return ""

    c_bash = c_sh = c_true

    def c_exit(self, a, i):
        return "EXIT"

    c_logout = c_exit

    # ------------------------------------------------------------------ adaptive breadcrumbs
    async def maybe_plant(self, cmd: str):
        verb = cmd.strip().split(" ", 1)[0] if cmd.strip() else ""
        if verb not in SEARCH_VERBS:
            return None
        text = re.sub(r"/etc/passwd|/etc/shadow", "", cmd)
        for theme, (rx, path) in bait.BREADCRUMBS.items():
            if theme in self.planted or not re.search(rx, text, re.I):
                continue
            if verb == "cat" and theme != "cloud keys":
                continue
            self.planted.add(theme)
            tok = await mint_token(self.ip, "breadcrumb", posixpath.basename(path), with_cred=True)
            d = posixpath.dirname(path)
            parts = d.split("/")
            for k in range(2, len(parts) + 1):
                sub = "/".join(parts[:k])
                if not self.fs.exists(sub):
                    self.fs.mkdir(sub)
            self.fs.write(path, bait.breadcrumb_content(theme, tok))
            emit(DECOY, self.ip, "breadcrumb_planted", {"theme": theme, "path": path.replace("/home/deploy", "~"),
                                                        "token": tok["token"], "trigger": cmd}, self.fp)
            return theme
        return None


MOTD = ("Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
        " * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n\n"
        "  System information as of {date}\n\n  System load:  0.21               Processes:             187\n"
        "  Usage of /:   73.0% of 193.66GB   Users logged in:       0\n  Memory usage: 66%                IPv4 address for eth0: 10.0.4.21\n\n"
        "Last login: Thu Nov 28 02:10:44 2024 from 10.0.4.12\n")


async def handle_process(process: asyncssh.SSHServerProcess):
    conn = process.channel.get_connection()
    meta = CONN_META.get(conn, {"ip": "0.0.0.0", "fp": None})
    user = process.get_extra_info("username") or meta.get("user") or "deploy"
    sh = Shell(user, meta["ip"], meta["fp"])

    async def run(cmd: str):
        sh.history.append(cmd)
        improvised = []
        for part in sh.unknown_parts(cmd)[:3]:
            if part not in sh.improv:
                r = await improvise(part, user, sh.cwd, sh.sid, sh.transcript[-10:])
                if r and r.get("output") is not None:
                    sh.improv[part] = r["output"]
            if part in sh.improv:
                improvised.append(part)
        out = sh.run_line(cmd)
        if out in ("SUDO_PROMPT", "SU_PROMPT"):
            prompt = f"[sudo] password for {user}: " if out == "SUDO_PROMPT" else "Password: "
            process.stdout.write(prompt)
            process.channel.set_echo(False)
            try:
                pw = (await process.stdin.readline()).rstrip("\n")
            finally:
                process.channel.set_echo(True)
            await asyncio.sleep(1.2)
            out = (f"\n{user} is not in the sudoers file.  This incident will be reported.\n" if out == "SUDO_PROMPT"
                   else "\nsu: Authentication failure\n")
            emit(DECOY, sh.ip, "auth_fail", {"username": "root" if "SU" in prompt else user, "password": pw,
                                             "method": "sudo" if "sudo" in prompt else "su"}, sh.fp)
        shown = "" if out == "EXIT" else out
        sh.transcript.append((cmd, shown[:400]))
        await emit_wait(DECOY, sh.ip, "command", {"cmd": cmd, "output": shown[:4000], "cwd": sh.cwd, "user": user,
                                       "prompt": sh.prompt(), "t": round(time.time() - sh.started, 2),
                                             **({"improvised_by": "gemini", "improvised": improvised} if improvised else {})}, sh.fp)
        await sh.maybe_plant(cmd)
        return out

    if process.command:  # ssh host 'cmd'
        await asyncio.sleep(random.uniform(0.05, 0.4))  # same jitter as the interactive shell
        out = await run(process.command)
        process.stdout.write("" if out == "EXIT" else out)
        process.exit(0)
        return

    process.stdout.write(MOTD.format(date=time.strftime("%a %b %e %H:%M:%S UTC %Y", time.gmtime())))
    while not process.stdin.at_eof():
        process.stdout.write(sh.prompt())
        try:
            line = await process.stdin.readline()
        except (asyncssh.BreakReceived, asyncssh.SignalReceived):
            process.stdout.write("^C\n")
            continue
        except asyncssh.TerminalSizeChanged:
            continue
        except (asyncssh.ConnectionLost, BrokenPipeError):
            break
        if not line:
            break
        cmd = line.rstrip("\r\n")
        if not cmd.strip():
            continue
        await asyncio.sleep(random.uniform(0.05, 0.4))  # response jitter: a real box is never perfectly instant
        out = await run(cmd)
        if out == "EXIT":
            process.stdout.write("logout\n")
            break
        process.stdout.write(out)
    process.exit(0)


async def handle_conn(sock: socket.socket, addr, key):
    loop = asyncio.get_running_loop()
    real_ip = addr[0]
    if TRUST_PROXY:  # the gateway prefixes "PROXY TCP4 <src> <dst> <sport> <dport>\r\n"
        hdr = b""
        try:
            while not hdr.endswith(b"\r\n") and len(hdr) < 108:
                ch = await asyncio.wait_for(loop.sock_recv(sock, 1), 5)
                if not ch:
                    sock.close()
                    return
                hdr += ch
        except TimeoutError:
            sock.close()
            return
        parts = hdr.decode(errors="replace").split()
        if len(parts) >= 3 and parts[0] == "PROXY":
            real_ip = parts[2]
    try:
        await asyncssh.run_server(
            sock, server_host_keys=[key], server_factory=lambda: DecoyServer(real_ip),
            process_factory=handle_process, server_version=persona.SSH_BANNER,
            login_timeout=120, keepalive_interval=30,
        )
    except Exception as exc:
        log.info("ssh session from %s ended: %s", real_ip, exc)


async def main():
    key = asyncssh.generate_private_key("ssh-ed25519")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(128)
    srv.setblocking(False)
    log.info("fake SSH listening on %s (proxy protocol %s)", PORT, TRUST_PROXY)
    loop = asyncio.get_running_loop()
    while True:
        sock, addr = await loop.sock_accept(srv)
        asyncio.create_task(handle_conn(sock, addr, key))


if __name__ == "__main__":
    asyncio.run(main())
