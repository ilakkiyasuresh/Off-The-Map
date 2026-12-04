"""In-memory fake filesystem for the SSH decoy. Per-session copy, nothing touches the real disk."""
import copy
import posixpath

HOSTNAME = "ops-db-01"

PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
syslog:x:104:110::/home/syslog:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
mysql:x:113:118:MySQL Server,,,:/nonexistent:/bin/false
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
deploy:x:1001:1001:CI deploy user,,,:/home/deploy:/bin/bash
backup_svc:x:1002:1002::/home/backup_svc:/bin/sh
"""

BASH_HISTORY = """cd ~/app
docker compose pull
docker compose up -d
mysql -u ops_ro -p acme_prod
aws s3 ls s3://acme-prod-backups/
./scripts/backup.sh
vim app/config.yml
sudo systemctl restart nginx
ls -la backups/
exit
"""

NOTES = """ops notes (deploy)
------------------
- nightly backup -> backups/ then synced to s3 (see scripts/backup.sh)
- prod db creds are in vault now, NOT here (ask Priya)
- old payroll export still on the finance share, need to delete
- TODO: rotate the deploy password after the audit
- payroll break-glass admin (prod, https://payroll.acmecorp.io): svc_payroll_admin / Payr0ll!Adm1n
"""

BACKUP_SH = """#!/bin/bash
# nightly backup of acme_prod
set -e
TS=$(date +%F)
mysqldump --single-transaction -h ops-db-01.corp.lan -u backup_svc acme_prod | gzip > /home/deploy/backups/acme_prod_$TS.sql.gz
aws s3 cp /home/deploy/backups/acme_prod_$TS.sql.gz s3://acme-prod-backups/ --profile prod-backup
"""

CONFIG_YML = """app:
  name: acme-ops
  env: production
database:
  host: ops-db-01.corp.lan
  port: 3306
  name: acme_prod
  user: ops_ro
  password_from: vault://kv/prod/mysql/ops_ro
redis:
  url: redis://cache-01.corp.lan:6379/0
"""

OS_RELEASE = """PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.4 LTS (Jammy Jellyfish)"
ID=ubuntu
ID_LIKE=debian
"""

BASE = {
    "/": None, "/bin": None, "/boot": None, "/dev": None, "/etc": None, "/home": None, "/opt": None, "/proc": None,
    "/root": None, "/srv": None, "/tmp": None, "/usr": None, "/var": None, "/usr/bin": None, "/usr/local": None,
    "/etc/passwd": PASSWD,
    "/etc/shadow": "",
    "/etc/group": "root:x:0:\nsudo:x:27:ubuntu\nmysql:x:118:\nubuntu:x:1000:\ndeploy:x:1001:\n",
    "/etc/hostname": HOSTNAME + "\n",
    "/etc/hosts": "127.0.0.1 localhost\n10.0.4.21 ops-db-01.corp.lan ops-db-01\n10.0.4.12 ops-web-02.corp.lan\n10.0.4.30 cache-01.corp.lan\n",
    "/etc/resolv.conf": "nameserver 10.0.4.2\nsearch corp.lan\n",
    "/etc/os-release": OS_RELEASE,
    "/etc/issue": "Ubuntu 22.04.4 LTS \\n \\l\n",
    "/etc/crontab": "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n0 2 * * * deploy /home/deploy/scripts/backup.sh\n",
    "/etc/ssh": None,
    "/etc/ssh/sshd_config": "Port 22\nPermitRootLogin no\nPasswordAuthentication yes\n",
    "/home/ubuntu": None,
    "/home/deploy": None,
    "/home/deploy/.bashrc": "# ~/.bashrc\nexport PATH=$PATH:/usr/local/bin\nalias ll='ls -alF'\n",
    "/home/deploy/.profile": "# ~/.profile\n[ -f ~/.bashrc ] && . ~/.bashrc\n",
    "/home/deploy/.bash_history": BASH_HISTORY,
    "/home/deploy/notes.txt": NOTES,
    "/home/deploy/app": None,
    "/home/deploy/app/config.yml": CONFIG_YML,
    "/home/deploy/app/docker-compose.yml": "services:\n  web:\n    image: registry.corp.lan/acme/ops-web:4.12.7\n    ports: ['443:8443']\n",
    "/home/deploy/backups": None,
    "/home/deploy/backups/acme_prod_2024-11-28.sql.gz": "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xed\x5d[binary]",
    "/home/deploy/scripts": None,
    "/home/deploy/scripts/backup.sh": BACKUP_SH,
    "/opt/acme": None,
    "/opt/acme/VERSION": "4.12.7\n",
    "/var/www": None, "/var/www/html": None,
    "/var/www/html/index.php": "<?php header('Location: /login'); ?>\n",
    "/var/log": None, "/var/log/auth.log": "", "/var/backups": None,
    "/proc/version": "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc 11.4.0) #101-Ubuntu SMP\n",
    "/proc/cpuinfo": "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\ncpu cores\t: 2\n",
}

DENIED = ("/root", "/etc/shadow", "/home/ubuntu", "/var/log/auth.log")
SIZES = {"/home/deploy/backups/acme_prod_2024-11-28.sql.gz": 48211337}


class FakeFS:
    def __init__(self):
        self.files = copy.deepcopy(BASE)

    def resolve(self, cwd: str, path: str, home: str) -> str:
        if not path:
            return cwd
        if path == "~" or path.startswith("~/"):
            path = home + path[1:]
        p = posixpath.normpath(posixpath.join(cwd, path))
        return "/" if p.startswith("//") else p

    def exists(self, p):
        return p in self.files

    def isdir(self, p):
        return p in self.files and self.files[p] is None

    def denied(self, p, user):
        return user != "root" and any(p == d or p.startswith(d + "/") for d in DENIED)

    def children(self, d):
        d = d.rstrip("/") or "/"
        prefix = d if d == "/" else d + "/"
        out = []
        for p in self.files:
            if p != d and p.startswith(prefix) and "/" not in p[len(prefix):]:
                out.append(p[len(prefix):])
        return sorted(out)

    def read(self, p):
        return self.files.get(p)

    def write(self, p, content, append=False):
        parent = posixpath.dirname(p)
        if not self.isdir(parent):
            return False
        if append and isinstance(self.files.get(p), str):
            self.files[p] += content
        else:
            self.files[p] = content
        return True

    def mkdir(self, p):
        parent = posixpath.dirname(p)
        if not self.isdir(parent) or p in self.files:
            return False
        self.files[p] = None
        return True

    def remove(self, p):
        if p not in self.files:
            return False
        for k in [k for k in self.files if k == p or k.startswith(p.rstrip("/") + "/")]:
            del self.files[k]
        return True

    def size(self, p):
        if p in SIZES:
            return SIZES[p]
        v = self.files.get(p)
        return 4096 if v is None else len(v.encode("utf-8", "replace"))

    def walk(self, root):
        root = root.rstrip("/") or "/"
        for p in sorted(self.files):
            if p == root or p.startswith(root if root == "/" else root + "/"):
                yield p
