"""Модель данных НЦИС-КВЭ (SQLite). Журналы аудита и переписки защищены триггерами от изменения."""
import hashlib
import secrets
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, bin TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, org_id INTEGER REFERENCES orgs(id), login TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL, role TEXT NOT NULL, pw_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
  conflicts TEXT NOT NULL DEFAULT '', attest_sections TEXT NOT NULL DEFAULT '', attest_until TEXT NOT NULL DEFAULT '',
  sig_key TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY, code TEXT UNIQUE, name TEXT NOT NULL, customer_id INTEGER NOT NULL REFERENCES users(id),
  customer_name TEXT NOT NULL, designer TEXT NOT NULL, location TEXT NOT NULL, stage TEXT NOT NULL, kind TEXT NOT NULL,
  org_id INTEGER NOT NULL REFERENCES orgs(id), lead_id INTEGER REFERENCES users(id),
  status TEXT NOT NULL, created_at TEXT NOT NULL, submitted_at TEXT, check_note TEXT NOT NULL DEFAULT '', deadline TEXT
);
CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id), doc_type TEXT NOT NULL, filename TEXT NOT NULL,
  version INTEGER NOT NULL, size INTEGER NOT NULL, ext TEXT NOT NULL, sha256 TEXT NOT NULL, author_id INTEGER NOT NULL REFERENCES users(id),
  uploaded_at TEXT NOT NULL, classification TEXT NOT NULL, prev_id INTEGER REFERENCES documents(id)
);
CREATE TABLE IF NOT EXISTS sections (
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id), name TEXT NOT NULL,
  expert_id INTEGER NOT NULL REFERENCES users(id), basis TEXT NOT NULL, due TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', result TEXT NOT NULL DEFAULT '', UNIQUE(project_id, name)
);
CREATE TABLE IF NOT EXISTS assignment_history (
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, at TEXT NOT NULL, by_id INTEGER NOT NULL, text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS remarks (
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id), section_id INTEGER NOT NULL REFERENCES sections(id),
  doc_id INTEGER NOT NULL REFERENCES documents(id), sheet TEXT NOT NULL DEFAULT '', text TEXT NOT NULL, basis TEXT NOT NULL,
  category TEXT NOT NULL, due TEXT NOT NULL, status TEXT NOT NULL, created_by INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS remark_events (
  id INTEGER PRIMARY KEY, remark_id INTEGER NOT NULL REFERENCES remarks(id), at TEXT NOT NULL, user_id INTEGER NOT NULL,
  action TEXT NOT NULL, text TEXT NOT NULL DEFAULT '', doc_id INTEGER
);
CREATE TABLE IF NOT EXISTS conclusions (
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id), version INTEGER NOT NULL, text TEXT NOT NULL,
  sha256 TEXT NOT NULL, created_by INTEGER NOT NULL, created_at TEXT NOT NULL,
  signed_by INTEGER, signed_at TEXT, signature TEXT, sig_meta TEXT
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, at TEXT NOT NULL, text TEXT NOT NULL, project_id INTEGER
);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id), correlation_id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, sent_at TEXT, answered_at TEXT, response TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, user_id INTEGER, org_id INTEGER, action TEXT NOT NULL,
  object TEXT NOT NULL, details TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);

-- неизменяемость журналов, переписки и подписанных заключений
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'журнал аудита неизменяем'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'журнал аудита неизменяем'); END;
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON remark_events BEGIN SELECT RAISE(ABORT, 'история переписки неизменяема'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON remark_events BEGIN SELECT RAISE(ABORT, 'история переписки неизменяема'); END;
CREATE TRIGGER IF NOT EXISTS signed_no_update BEFORE UPDATE ON conclusions WHEN OLD.signature IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'подписанное заключение нельзя изменить'); END;
CREATE TRIGGER IF NOT EXISTS signed_no_delete BEFORE DELETE ON conclusions WHEN OLD.signature IS NOT NULL
  BEGIN SELECT RAISE(ABORT, 'подписанное заключение нельзя удалить'); END;
CREATE TRIGGER IF NOT EXISTS docs_no_update BEFORE UPDATE ON documents BEGIN SELECT RAISE(ABORT, 'версии документов неизменяемы'); END;
"""


def connect(path):
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init(path):
    con = connect(path)
    con.executescript(SCHEMA)
    con.commit()
    return con


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000).hex()
    return f"{salt}${digest}"


def check_password(password, stored):
    salt = stored.split("$", 1)[0]
    return secrets.compare_digest(hash_password(password, salt), stored)
