"""In-memory fake filesystem for the SSH decoy. Per-session copy, nothing touches the real disk."""
import copy
import posixpath

import persona

HOSTNAME = persona.HOST  # rotates on startup (see engine/persona.py)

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
priya:x:1003:1003:Priya Raman (DBA),,,:/home/priya:/bin/bash
arjun:x:1004:1004:Arjun Mehta (SRE),,,:/home/arjun:/bin/bash
"""

BASH_HISTORY = """cd ~/app
git pull origin main
docker compose pull
docker compose up -d
docker compose logs -f --tail 50 web
mysql -u ops_ro -p acme_prod
aws s3 ls s3://acme-prod-backups/
aws s3 ls s3://acme-prod-backups/ --profile prod-backup | tail
./scripts/backup.sh
ls -la backups/
du -sh backups/*
vim app/config.yml
sudo systemctl restart nginx
curl -sI https://ops.acmecorp.io | head -3
df -h
free -m
tail -n 100 /var/log/nginx/error.log
crontab -l
cd ~/scripts && ./backup.sh && cd -
scp backups/acme_prod_2024-11-27.sql.gz backup_svc@fin-backup-02.corp.lan:/srv/backups/
rm backups/acme_prod_2024-11-2*.sql.gz
docker ps
docker exec -it app-web-1 php artisan migrate:status
exit
"""

BACKUP_SVC_HISTORY = """mysqldump --single-transaction -h ops-db-01.corp.lan -u backup_svc acme_prod | gzip > /srv/backups/acme_prod.sql.gz
ls -la /srv/backups
exit
"""

DPKG_LOG = """2024-10-24 09:12:44 startup archives unpack
2024-10-24 09:12:45 upgrade openssl:amd64 3.0.2-0ubuntu1.15 3.0.2-0ubuntu1.18
2024-10-24 09:12:47 status installed openssl:amd64 3.0.2-0ubuntu1.18
2024-11-06 06:31:02 upgrade mysql-server-8.0:amd64 8.0.35-0ubuntu0.22.04.1 8.0.39-0ubuntu0.22.04.1
2024-11-06 06:31:40 status installed mysql-server-8.0:amd64 8.0.39-0ubuntu0.22.04.1
2024-11-19 06:25:13 upgrade nginx:amd64 1.18.0-6ubuntu14.4 1.18.0-6ubuntu14.5
2024-11-19 06:25:15 status installed nginx:amd64 1.18.0-6ubuntu14.5
"""

APT_HISTORY = """Start-Date: 2024-11-06  06:30:51
Commandline: /usr/bin/unattended-upgrade
Upgrade: mysql-server-8.0:amd64 (8.0.35-0ubuntu0.22.04.1, 8.0.39-0ubuntu0.22.04.1)
End-Date: 2024-11-06  06:31:44

Start-Date: 2024-11-19  06:25:02
Commandline: /usr/bin/unattended-upgrade
Upgrade: nginx:amd64 (1.18.0-6ubuntu14.4, 1.18.0-6ubuntu14.5)
End-Date: 2024-11-19  06:25:16
"""

CLOUD_INIT_LOG = """2023-03-14 10:02:11,442 - util.py[DEBUG]: Cloud-init v. 23.1.1-0ubuntu0~22.04.1 running 'init-local'
2023-03-14 10:02:12,918 - util.py[DEBUG]: Writing to /etc/hostname - wb: [644] 10 bytes
2023-03-14 10:02:19,301 - cc_ssh.py[DEBUG]: Generating ssh host keys
"""

CRON_D = {
    "/etc/cron.d/acme-backup": "# nightly prod backup (OPS-1874)\n0 2 * * * deploy /home/deploy/scripts/backup.sh >> /var/log/acme-backup.log 2>&1\n",
    "/etc/cron.d/certbot": "0 */12 * * * root test -x /usr/bin/certbot && perl -e 'sleep int(rand(43200))' && certbot -q renew\n",
    "/etc/cron.d/sysstat": "5-55/10 * * * * root command -v debian-sa1 > /dev/null && debian-sa1 1 1\n",
    "/etc/cron.d/mysql-rotate": "30 3 * * 0 root /usr/local/sbin/rotate-binlogs.sh\n",
}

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
    "/etc/crontab": "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n",
    "/etc/cron.d": None, **CRON_D,
    "/etc/ssh": None,
    "/etc/ssh/sshd_config": "Port 22\nPermitRootLogin no\nPasswordAuthentication yes\n",
    "/home/ubuntu": None, "/home/priya": None, "/home/arjun": None,
    "/home/backup_svc": None,
    "/home/backup_svc/.profile": "# ~/.profile\n",
    "/home/backup_svc/.bash_history": BACKUP_SVC_HISTORY,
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
    "/var/log": None, "/var/log/auth.log": "", "/var/log/syslog": "", "/var/log/kern.log": "",
    "/var/log/dpkg.log": DPKG_LOG, "/var/log/cloud-init.log": CLOUD_INIT_LOG,
    "/var/log/apt": None, "/var/log/apt/history.log": APT_HISTORY,
    "/var/log/nginx": None, "/var/log/nginx/access.log": "", "/var/log/nginx/error.log": "",
    "/var/log/mysql": None, "/var/log/mysql/error.log": "",
    "/var/log/acme-backup.log": "2024-12-03 02:00:01 backup start\n2024-12-03 02:07:44 uploaded acme_prod_2024-12-03.sql.gz (46.1 MiB)\n2024-12-04 02:00:01 backup start\n2024-12-04 02:07:52 uploaded acme_prod_2024-12-04.sql.gz (46.2 MiB)\n",
    "/var/backups": None,
    # not a container: no /.dockerenv, and PID 1 is systemd in the root cgroup
    "/proc/1": None, "/proc/1/cgroup": "0::/init.scope\n", "/proc/self": None, "/proc/self/cgroup": "0::/user.slice/user-1001.slice/session-412.scope\n",
    "/proc/1/comm": "systemd\n",
    "/proc/version": "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc 11.4.0) #101-Ubuntu SMP\n",
    "/proc/cpuinfo": "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\ncpu cores\t: 2\n",
}

DENIED = ("/root", "/etc/shadow", "/home/ubuntu", "/home/priya", "/home/arjun", "/var/log/auth.log", "/var/log/syslog",
          "/var/log/kern.log", "/var/log/nginx", "/var/log/mysql")
# believable last-modified times instead of one date for everything
MTIMES = {"/home/deploy/.bash_history": "Dec  3 18:42", "/home/deploy/notes.txt": "Nov 14 11:05",
          "/home/deploy/backups": "Dec  4 02:07", "/home/deploy/scripts/backup.sh": "Sep 30 16:20",
          "/var/log/dpkg.log": "Nov 19 06:25", "/var/log/acme-backup.log": "Dec  4 02:07", "/etc/passwd": "Oct  2 09:41",
          "/etc/crontab": "Mar 14  2023", "/home/backup_svc/.bash_history": "Oct 11 22:03"}
_DATES = ["Mar 14  2023", "Aug  2  2023", "Jan 19  2024", "Jun  7  2024", "Sep 30 16:20", "Oct 24 09:12", "Nov  6 06:31", "Nov 28 02:14"]
SIZES = {"/home/deploy/backups/acme_prod_2024-11-28.sql.gz": 48211337, "/var/log/auth.log": 1843211, "/var/log/syslog": 9927340,
         "/var/log/kern.log": 211043}


BASE = {k: persona.fix(v) for k, v in BASE.items()}
CRON_D = {k: persona.fix(v) for k, v in CRON_D.items()}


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

    def mtime(self, p):
        if p in MTIMES:
            return MTIMES[p]
        if p.startswith("/home/deploy"):
            return "Nov 28 02:14"
        return _DATES[sum(map(ord, p)) % len(_DATES)]

    def walk(self, root):
        root = root.rstrip("/") or "/"
        for p in sorted(self.files):
            if p == root or p.startswith(root if root == "/" else root + "/"):
                yield p
