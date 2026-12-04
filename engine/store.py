"""Append-only SQLite (WAL) event store. One writer (the engine), many readers."""
import json
import secrets
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  session_id TEXT NOT NULL,
  src_ip TEXT NOT NULL,
  decoy TEXT NOT NULL,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL,
  summary TEXT NOT NULL,
  payload TEXT NOT NULL,
  techniques TEXT NOT NULL,
  fingerprint TEXT
);
CREATE INDEX IF NOT EXISTS ev_session ON events(session_id, id);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  src_ip TEXT NOT NULL,
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  fingerprints TEXT NOT NULL DEFAULT '[]',
  decoys TEXT NOT NULL DEFAULT '[]',
  techniques TEXT NOT NULL DEFAULT '[]',
  event_count INTEGER NOT NULL DEFAULT 0,
  max_severity TEXT NOT NULL DEFAULT 'info',
  status TEXT NOT NULL DEFAULT 'active',
  blocked_at REAL,
  refused_attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sess_ip ON sessions(src_ip, last_seen);

CREATE TABLE IF NOT EXISTS tokens (
  token TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  filename TEXT NOT NULL,
  session_id TEXT,
  src_ip TEXT,
  created REAL NOT NULL,
  cred_user TEXT,
  cred_pass TEXT,
  fired INTEGER NOT NULL DEFAULT 0,
  first_fired REAL,
  last_fired REAL,
  last_fire_ip TEXT,
  last_fire_via TEXT
);

CREATE TABLE IF NOT EXISTS blocks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT,
  ip TEXT NOT NULL,
  created REAL NOT NULL,
  expires REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  method TEXT,
  enforced_at REAL,
  rule TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dossiers (
  session_id TEXT PRIMARY KEY,
  created REAL NOT NULL,
  source TEXT NOT NULL,
  event_count INTEGER NOT NULL,
  data TEXT NOT NULL
);
"""

SEV_ORDER = ["info", "low", "medium", "high", "critical"]
SESSION_IDLE_S = 30 * 60


def sev_max(a: str, b: str) -> str:
    return a if SEV_ORDER.index(a) >= SEV_ORDER.index(b) else b


class Store:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(sessions)")}
        for col in ("returning_of", "returning_ip", "allowlisted"):  # added after the MVP: migrate older databases in place
            if col not in cols:
                self.db.execute(f"ALTER TABLE sessions ADD COLUMN {col} TEXT")
        tcols = {r[1] for r in self.db.execute("PRAGMA table_info(tokens)")}
        for col in ("aws_key_id", "aws_secret"):
            if col not in tcols:
                self.db.execute(f"ALTER TABLE tokens ADD COLUMN {col} TEXT")

    # ---------- helpers ----------
    def _q(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def _one(self, sql, args=()):
        rows = self._q(sql, args)
        return rows[0] if rows else None

    @staticmethod
    def event_dict(r) -> dict:
        return {
            "id": r["id"], "ts": r["ts"], "session_id": r["session_id"], "src_ip": r["src_ip"],
            "decoy": r["decoy"], "kind": r["kind"], "severity": r["severity"], "summary": r["summary"],
            "payload": json.loads(r["payload"]), "techniques": json.loads(r["techniques"]),
            "fingerprint": r["fingerprint"],
        }

    @staticmethod
    def session_dict(r) -> dict:
        d = dict(r)
        for k in ("fingerprints", "decoys", "techniques"):
            d[k] = json.loads(d[k])
        return d

    # ---------- sessions ----------
    def session_for(self, src_ip: str, now: float) -> dict:
        """Stitch by source IP: reuse a session seen in the last 30 min, else open a new one."""
        with self.lock:
            r = self._one(
                "SELECT * FROM sessions WHERE src_ip=? AND last_seen>? ORDER BY last_seen DESC LIMIT 1",
                (src_ip, now - SESSION_IDLE_S),
            )
            if r:
                return self.session_dict(r)
            sid = "S-" + secrets.token_hex(3).upper()
            self.db.execute(
                "INSERT INTO sessions(id, src_ip, first_seen, last_seen) VALUES (?,?,?,?)",
                (sid, src_ip, now, now),
            )
            return self.session_dict(self._one("SELECT * FROM sessions WHERE id=?", (sid,)))

    def get_session(self, sid: str):
        r = self._one("SELECT * FROM sessions WHERE id=?", (sid,))
        return self.session_dict(r) if r else None

    def list_sessions(self, limit=100):
        return [self.session_dict(r) for r in self._q("SELECT * FROM sessions ORDER BY last_seen DESC LIMIT ?", (limit,))]

    def _safe_cols(self, table: str, fields: dict) -> str:
        """`col=?, ...` for an UPDATE, after checking every name is a real column of `table`.

        Column names cannot be bound as SQL parameters, so they are whitelisted against the schema
        instead; values are always bound."""
        with self.lock:
            known = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
        bad = set(fields) - known
        if bad:
            raise ValueError(f"unknown {table} column(s): {sorted(bad)}")
        return ", ".join(f"{k}=?" for k in fields)

    def update_session(self, sid: str, **fields) -> None:
        """Update named columns of one session (lists and dicts are stored as JSON)."""
        if not fields:
            return
        cols = self._safe_cols("sessions", fields)
        vals = [json.dumps(v) if isinstance(v, (list, dict)) else v for v in fields.values()]
        with self.lock:
            self.db.execute(f"UPDATE sessions SET {cols} WHERE id=?", (*vals, sid))  # noqa: S608 - columns whitelisted

    # ---------- events ----------
    def add_event(self, *, ts, session_id, src_ip, decoy, kind, severity, summary, payload, techniques, fingerprint=None) -> dict:
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO events(ts, session_id, src_ip, decoy, kind, severity, summary, payload, techniques, fingerprint)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (ts, session_id, src_ip, decoy, kind, severity, summary, json.dumps(payload), json.dumps(techniques), fingerprint),
            )
            eid = cur.lastrowid
            s = self.get_session(session_id)
            if s:
                fps = s["fingerprints"]
                if fingerprint and fingerprint not in fps:
                    fps.append(fingerprint)
                decoys = s["decoys"]
                if decoy not in decoys and decoy not in ("canary", "engine", "gateway"):
                    decoys.append(decoy)
                techs = s["techniques"]
                for t in techniques:
                    if t["id"] not in techs:
                        techs.append(t["id"])
                self.update_session(
                    session_id,
                    last_seen=max(s["last_seen"], ts),
                    fingerprints=fps, decoys=decoys, techniques=techs,
                    event_count=s["event_count"] + 1,
                    max_severity=sev_max(s["max_severity"], severity),
                )
            return self.event_dict(self._one("SELECT * FROM events WHERE id=?", (eid,)))

    def events(self, session_id=None, limit=300, after_id=0):
        if session_id:
            rows = self._q("SELECT * FROM events WHERE session_id=? AND id>? ORDER BY id ASC LIMIT ?", (session_id, after_id, limit))
        else:
            rows = self._q("SELECT * FROM (SELECT * FROM events WHERE id>? ORDER BY id DESC LIMIT ?) ORDER BY id ASC", (after_id, limit))
        return [self.event_dict(r) for r in rows]

    # ---------- tokens ----------
    def add_token(self, *, kind, filename, session_id, src_ip, cred_user=None, cred_pass=None,
                  aws_key_id=None, aws_secret=None) -> dict:
        tok = secrets.token_hex(5)
        with self.lock:
            self.db.execute(
                "INSERT INTO tokens(token, kind, filename, session_id, src_ip, created, cred_user, cred_pass, aws_key_id, aws_secret)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (tok, kind, filename, session_id, src_ip, time.time(), cred_user, cred_pass, aws_key_id, aws_secret),
            )
        return self.get_token(tok)

    def token_by_aws_key(self, key_id):
        """Bait files show the minted key and a '...PROD' sibling (same first 16 chars): both count."""
        if not key_id or len(key_id) < 16:
            return None
        r = self._one("SELECT * FROM tokens WHERE aws_key_id=? OR substr(aws_key_id,1,16)=?", (key_id, key_id[:16]))
        return dict(r) if r else None

    def get_token(self, tok):
        r = self._one("SELECT * FROM tokens WHERE token=?", (tok,))
        return dict(r) if r else None

    def token_by_cred(self, user):
        r = self._one("SELECT * FROM tokens WHERE cred_user=?", (user,))
        return dict(r) if r else None

    def fire_token(self, tok, ip, via):
        now = time.time()
        with self.lock:
            self.db.execute(
                "UPDATE tokens SET fired=fired+1, first_fired=COALESCE(first_fired, ?), last_fired=?, last_fire_ip=?, last_fire_via=? WHERE token=?",
                (now, now, ip, via, tok),
            )
        return self.get_token(tok)

    def list_tokens(self):
        return [dict(r) for r in self._q("SELECT * FROM tokens ORDER BY created DESC")]

    # ---------- blocks ----------
    def add_block(self, *, session_id, ip, ttl_s, rule) -> dict:
        now = time.time()
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO blocks(session_id, ip, created, expires, rule) VALUES (?,?,?,?,?)",
                (session_id, ip, now, now + ttl_s, json.dumps(rule)),
            )
            return self.get_block(cur.lastrowid)

    def get_block(self, bid):
        r = self._one("SELECT * FROM blocks WHERE id=?", (bid,))
        if not r:
            return None
        d = dict(r)
        d["rule"] = json.loads(d["rule"])
        return d

    def list_blocks(self, active_only=False):
        now = time.time()
        if active_only:
            rows = self._q("SELECT * FROM blocks WHERE status IN ('pending','enforced') AND expires>? ORDER BY id", (now,))
        else:
            rows = self._q("SELECT * FROM blocks ORDER BY id DESC")
        out = []
        for r in rows:
            d = dict(r)
            d["rule"] = json.loads(d["rule"])
            out.append(d)
        return out

    def update_block(self, bid: int, **fields) -> None:
        """Update named columns of one block rule."""
        if not fields:
            return
        cols = self._safe_cols("blocks", fields)
        with self.lock:
            self.db.execute(f"UPDATE blocks SET {cols} WHERE id=?", (*fields.values(), bid))  # noqa: S608 - columns whitelisted

    # ---------- dossiers ----------
    def save_dossier(self, session_id, source, event_count, data):
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO dossiers(session_id, created, source, event_count, data) VALUES (?,?,?,?,?)",
                (session_id, time.time(), source, event_count, json.dumps(data)),
            )

    def get_dossier(self, session_id):
        r = self._one("SELECT * FROM dossiers WHERE session_id=?", (session_id,))
        if not r:
            return None
        d = dict(r)
        d["data"] = json.loads(d["data"])
        return d

    # ---------- stats / reset ----------
    def stats(self):
        def c(sql, a=()):
            return self._one(sql, a)[0]
        return {
            "events": c("SELECT COUNT(*) FROM events"),
            "sessions": c("SELECT COUNT(*) FROM sessions"),
            "active_sessions": c("SELECT COUNT(*) FROM sessions WHERE status='active' AND last_seen>?", (time.time() - 600,)),
            "tokens_issued": c("SELECT COUNT(*) FROM tokens"),
            "tokens_fired": c("SELECT COUNT(*) FROM tokens WHERE fired>0"),
            "blocks_active": c("SELECT COUNT(*) FROM blocks WHERE status IN ('pending','enforced') AND expires>?", (time.time(),)),
        }

    def reset(self):
        with self.lock:
            for t in ("events", "sessions", "tokens", "blocks", "dossiers"):
                self.db.execute(f"DELETE FROM {t}")  # noqa: S608 - fixed table names
            self.db.execute("DELETE FROM sqlite_sequence")
