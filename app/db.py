import hashlib
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "portal.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  kind TEXT NOT NULL,              -- source | publish | image
  filename TEXT NOT NULL,
  status TEXT NOT NULL,            -- queued | running | done | failed
  error TEXT,
  pkg_count INTEGER DEFAULT 0,
  total INTEGER DEFAULT 0,
  critical INTEGER DEFAULT 0,
  high INTEGER DEFAULT 0,
  medium INTEGER DEFAULT 0,
  low INTEGER DEFAULT 0,
  other INTEGER DEFAULT 0,
  fixable INTEGER DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT
);
"""


def init():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with conn() as c:
        c.executescript(SCHEMA)
        cols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
        for col in ("repo_url", "branch", "commit_sha", "subfolder"):
            if col not in cols:
                c.execute(f"ALTER TABLE scans ADD COLUMN {col} TEXT")


@contextmanager
def conn():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    finally:
        c.close()


# ---------- passwords ----------
def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


# ---------- users ----------
def get_user_by_name(name):
    with conn() as c:
        return c.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()


def get_user(uid):
    with conn() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def list_users():
    with conn() as c:
        return c.execute("SELECT id, username, is_admin, created_at FROM users ORDER BY id").fetchall()


def create_user(name, pw, admin=False):
    with conn() as c:
        c.execute("INSERT INTO users(username, pw_hash, is_admin) VALUES(?,?,?)",
                  (name, hash_pw(pw), 1 if admin else 0))


def set_password(uid, pw):
    with conn() as c:
        c.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_pw(pw), uid))


def delete_user(uid):
    with conn() as c:
        c.execute("DELETE FROM users WHERE id=?", (uid,))


def count_admins():
    with conn() as c:
        return c.execute("SELECT COUNT(*) FROM users WHERE is_admin=1").fetchone()[0]


# ---------- scans ----------
def add_scan(sid, uid, name, kind, filename, repo_url=None, branch=None, commit_sha=None, subfolder=None):
    with conn() as c:
        c.execute("INSERT INTO scans(id,user_id,name,kind,filename,status,repo_url,branch,commit_sha,subfolder) "
                  "VALUES(?,?,?,?,?,'queued',?,?,?,?)",
                  (sid, uid, name, kind, filename, repo_url, branch, commit_sha, subfolder))


def find_git_scan(repo_url, branch, commit_sha, subfolder=""):
    with conn() as c:
        return c.execute("SELECT id FROM scans WHERE kind='git' AND repo_url=? AND branch=? AND commit_sha=? "
                         "AND COALESCE(subfolder,'')=? AND status IN ('queued','running','done') LIMIT 1",
                         (repo_url, branch, commit_sha, subfolder)).fetchone()


def get_scan(sid):
    with conn() as c:
        return c.execute(
            "SELECT s.*, u.username FROM scans s JOIN users u ON u.id=s.user_id WHERE s.id=?",
            (sid,)).fetchone()


def list_scans(uid=None):
    q = "SELECT s.*, u.username FROM scans s JOIN users u ON u.id=s.user_id"
    args = ()
    if uid is not None:
        q += " WHERE s.user_id=?"
        args = (uid,)
    q += " ORDER BY s.created_at DESC LIMIT 200"
    with conn() as c:
        return c.execute(q, args).fetchall()


def update_scan(sid, **fields):
    keys = ", ".join(f"{k}=?" for k in fields)
    with conn() as c:
        c.execute(f"UPDATE scans SET {keys} WHERE id=?", (*fields.values(), sid))


def delete_scan(sid):
    with conn() as c:
        c.execute("DELETE FROM scans WHERE id=?", (sid,))


def fail_stuck_scans():
    with conn() as c:
        c.execute("UPDATE scans SET status='failed', error='The scan was interrupted by a server restart. Please upload again.' "
                  "WHERE status IN ('queued','running')")
