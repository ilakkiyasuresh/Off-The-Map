"""Fake data and bait-file generators. Every bait file carries fresh canary tokens."""
import random
import secrets
import string
from datetime import UTC, datetime, timedelta

FIRST = ["Aarav", "Priya", "Rohan", "Ananya", "Vikram", "Sneha", "Karthik", "Divya", "Arjun", "Meera", "Rahul",
         "Kavya", "Siddharth", "Ishita", "Nikhil", "Pooja", "Aditya", "Neha", "Varun", "Lakshmi", "James", "Emma",
         "Liam", "Olivia", "Noah", "Sophia", "Mohammed", "Fatima", "Chen", "Yuki"]
LAST = ["Sharma", "Iyer", "Reddy", "Nair", "Patel", "Gupta", "Menon", "Rao", "Kumar", "Singh", "Das", "Joshi",
        "Smith", "Brown", "Wilson", "Khan", "Wang", "Tanaka", "Fernandes", "Pillai"]
CITIES = ["Chennai", "Bengaluru", "Vellore", "Mumbai", "Hyderabad", "Pune", "Delhi", "Kochi", "Singapore", "Dubai"]
PLANS = ["Starter", "Business", "Enterprise", "Business", "Starter"]


def _rng(seed: str):
    return random.Random(seed)


def customers(n=40, seed="acme"):
    r = _rng(seed)
    base = datetime(2022, 1, 1)
    rows = []
    for i in range(1, n + 1):
        first, last = r.choice(FIRST), r.choice(LAST)
        rows.append({
            "id": 1000 + i,
            "name": f"{first} {last}",
            "email": f"{first.lower()}.{last.lower()}{r.randint(1, 99)}@{r.choice(['gmail.com', 'outlook.com', 'yahoo.co.in', 'acmecorp.io'])}",
            "phone": f"+91 9{r.randint(100000000, 999999999)}",
            "city": r.choice(CITIES),
            "plan": r.choice(PLANS),
            "card_last4": f"{r.randint(0, 9999):04d}",
            "created_at": (base + timedelta(days=r.randint(0, 1000))).strftime("%Y-%m-%d"),
        })
    return rows


def payments(n=30, seed="acme-pay"):
    r = _rng(seed)
    return [{"id": 50000 + i, "customer_id": 1000 + r.randint(1, 40), "amount_inr": r.choice([999, 4999, 19999, 2499]),
             "status": r.choice(["paid", "paid", "paid", "refunded", "failed"]),
             "gateway_ref": "pay_" + "".join(r.choices(string.ascii_letters + string.digits, k=14))} for i in range(1, n + 1)]


def employees(n=20, seed="acme-emp"):
    r = _rng(seed)
    roles = ["SRE", "Backend Engineer", "Finance Analyst", "HR Manager", "DBA", "Support Lead", "CTO"]
    return [{"id": i, "name": f"{r.choice(FIRST)} {r.choice(LAST)}", "role": r.choice(roles),
             "salary_inr": r.randint(8, 60) * 100000, "ssh_user": f"emp{i:02d}"} for i in range(1, n + 1)]


def api_keys(n=6, seed="acme-keys"):
    r = _rng(seed)
    return [{"id": i, "service": s, "key_prefix": "ak_live_" + "".join(r.choices(string.ascii_lowercase + string.digits, k=6)),
             "owner": r.choice(["ci-bot", "billing", "ops"]), "last_used": f"2024-11-{r.randint(1, 28):02d}"}
            for i, s in enumerate(["stripe", "razorpay", "sendgrid", "twilio", "s3-backup", "datadog"][:n], 1)]


TABLES = {"customers": customers, "payments": payments, "employees": employees, "api_keys": api_keys}
ROW_COUNTS = {"customers": 48213, "payments": 210877, "employees": 312, "api_keys": 6}


def fake_aws_key():
    return "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16)), \
        "".join(secrets.choice(string.ascii_letters + string.digits + "/+") for _ in range(40))


def _sql_val(v):
    if isinstance(v, (int, float)):
        return str(v)
    return "'" + str(v).replace("'", "''") + "'"


def sql_dump(table: str, tok: dict) -> str:
    """mysqldump-looking file. Importing it into MySQL makes the server resolve the canary host
    (the same trick canarytokens.org uses); the comment carries an HTTP beacon too."""
    rows = TABLES.get(table, customers)()
    cols = list(rows[0].keys())
    host = tok["hostname"]
    out = [
        "-- MySQL dump 10.13  Distrib 8.0.35, for Linux (x86_64)",
        "--",
        "-- Host: ops-db-01.corp.lan    Database: acme_prod",
        "-- ------------------------------------------------------",
        "-- Server version\t8.0.35-0ubuntu0.22.04.1",
        f"-- Backup verified: {tok['beacon_url']}",
        "",
        "/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;",
        "/*!40101 SET NAMES utf8mb4 */;",
        "",
        "-- Replication bootstrap (do not remove)",
        f"SET @bb = CONCAT(\"CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD='{tok.get('cred_pass') or 'repl'}', "
        f"SOURCE_RETRY_COUNT=1, SOURCE_PORT=3306, SOURCE_HOST='{host}', SOURCE_USER='{tok.get('cred_user') or 'repl'}';\");",
        "PREPARE stmt FROM @bb; EXECUTE stmt; DEALLOCATE PREPARE stmt; START REPLICA;",
        "",
        f"DROP TABLE IF EXISTS `{table}`;",
        f"CREATE TABLE `{table}` (",
        ",\n".join(f"  `{c}` {'int' if isinstance(rows[0][c], int) else 'varchar(255)'}" for c in cols),
        ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
        "",
        f"LOCK TABLES `{table}` WRITE;",
        f"INSERT INTO `{table}` VALUES " + ",\n".join("(" + ",".join(_sql_val(r[c]) for c in cols) + ")" for r in rows) + ";",
        "UNLOCK TABLES;",
        "",
        f"-- backup service account: {tok.get('cred_user')} / {tok.get('cred_pass')} (ops-db-01.corp.lan:2222)",
        f"-- Dump completed on {datetime.now(UTC):%Y-%m-%d %H:%M:%S}",
        "",
    ]
    return "\n".join(out)


def aws_pair(tok: dict):
    """The token's own (alerting) AWS key when the engine minted one, else a throwaway."""
    if tok.get("aws_key_id"):
        return tok["aws_key_id"], tok["aws_secret"]
    return fake_aws_key()


def env_file(tok: dict) -> str:
    ak, sk = aws_pair(tok)
    return (
        "APP_ENV=production\nAPP_DEBUG=false\nAPP_URL=https://ops.acmecorp.io\n\n"
        "DB_HOST=ops-db-01.corp.lan\nDB_PORT=3306\nDB_DATABASE=acme_prod\n"
        f"DB_USERNAME={tok.get('cred_user')}\nDB_PASSWORD={tok.get('cred_pass')}\n\n"
        f"AWS_ACCESS_KEY_ID={ak}\nAWS_SECRET_ACCESS_KEY={sk}\nAWS_DEFAULT_REGION=ap-south-1\n"
        f"AWS_BUCKET=acme-prod-backups\nAWS_ENDPOINT_URL={tok.get('aws_endpoint') or 'https://' + tok['hostname']}\n\n"
        "SSH_DEPLOY_HOST=ops-db-01.corp.lan\nSSH_DEPLOY_PORT=2222\nSSH_DEPLOY_USER=deploy\n"
    )


BREADCRUMBS = {
    # theme: (regex over what the attacker typed, path to plant, content factory)
    "cloud keys": (r"\b(aws|s3|cloud|bucket|iam)\b", "/home/deploy/.aws/credentials"),
    "database passwords": (r"(password|secret|cred|mysql|db_pass|token)", "/home/deploy/.config/acme/db_passwords.txt"),
    "VPN access": (r"\b(vpn|ovpn|wireguard|wg0)\b", "/home/deploy/vpn/corp-vpn.ovpn"),
    "payroll data": (r"\b(payroll|salary|finance|hr)\b", "/home/deploy/backups/payroll_2024_q3.csv"),
}


def breadcrumb_content(theme: str, tok: dict) -> str:
    if theme == "cloud keys":
        ak, sk = aws_pair(tok)
        endpoint = tok.get("aws_endpoint") or f"https://{tok['hostname']}"
        return (f"[default]\naws_access_key_id = {ak}\naws_secret_access_key = {sk}\nregion = ap-south-1\n"
                f"endpoint_url = {endpoint}\n\n"
                f"[prod-backup]\naws_access_key_id = {ak[:-4]}PROD\naws_secret_access_key = {sk[::-1]}\n"
                f"region = ap-south-1\nendpoint_url = {endpoint}\n")
    if theme == "database passwords":
        return (f"# rotated 2024-10-02 -- do not commit\nprod  mysql  {tok.get('cred_user')}  {tok.get('cred_pass')}\n"
                f"stage mysql  app_stage  St4ge#2024\nbackup host: {tok['hostname']}\n")
    if theme == "VPN access":
        return (f"client\ndev tun\nproto udp\nremote {tok['hostname']} 1194\nresolv-retry infinite\nnobind\n"
                f"auth-user-pass\n# user: {tok.get('cred_user')} pass: {tok.get('cred_pass')}\n<ca>\n-----BEGIN CERTIFICATE-----\n"
                "MIIDSzCCAjOgAwIBAgIUQ2xhc2hPZkNvbW1pdHNWSVQwDQYJKoZIhvcNAQELBQAw\n-----END CERTIFICATE-----\n</ca>\n")
    rows = employees()
    lines = ["emp_id,name,role,salary_inr,bank_ifsc"] + [f"{e['id']},{e['name']},{e['role']},{e['salary_inr']},HDFC000{e['id']:04d}" for e in rows]
    return "\n".join(lines) + f"\n# export ref {tok['beacon_url']}\n"


# The bait text names the decoy host; keep it in step with the rotating persona.
import persona as _persona  # noqa: E402

for _f in ("sql_dump", "env_file", "breadcrumb_content"):
    globals()[_f] = (lambda f: lambda *a, **k: _persona.fix(f(*a, **k)))(globals()[_f])
