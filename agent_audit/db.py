"""SQLite storage for hook events.

Data lives in %USERPROFILE%\\.agent-audit\\audit.db by default. Set the
AGENT_AUDIT_HOME environment variable to use another folder (tests do this).
"""

import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              TEXT NOT NULL,
    session_id      TEXT,
    event           TEXT,
    tool_name       TEXT,
    tool_use_id     TEXT,
    agent_id        TEXT,
    agent_type      TEXT,
    cwd             TEXT,
    transcript_path TEXT,
    payload         TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events (session_id, id);
"""

COLUMNS = (
    "ts", "session_id", "event", "tool_name", "tool_use_id",
    "agent_id", "agent_type", "cwd", "transcript_path", "payload",
)


def data_dir():
    return os.environ.get("AGENT_AUDIT_HOME") or os.path.join(
        os.path.expanduser("~"), ".agent-audit"
    )


def db_path():
    return os.path.join(data_dir(), "audit.db")


def connect(path=None):
    path = path or db_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=3)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def insert_event(conn, row):
    values = [row.get(c) for c in COLUMNS]
    conn.execute(
        f"INSERT INTO events ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
        values,
    )
    conn.commit()


def events_for_session(conn, session_id, limit=5000):
    cur = conn.execute(
        "SELECT * FROM events WHERE session_id = ? ORDER BY id LIMIT ?",
        (session_id, limit),
    )
    return [dict(r) for r in cur.fetchall()]


def session_ids(conn):
    cur = conn.execute(
        "SELECT session_id, MIN(ts) AS first_ts, MAX(ts) AS last_ts, COUNT(*) AS n, "
        "MAX(cwd) AS cwd, MAX(transcript_path) AS transcript_path "
        "FROM events WHERE session_id IS NOT NULL GROUP BY session_id"
    )
    return [dict(r) for r in cur.fetchall()]


def recent_events(conn, limit=20):
    cur = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in cur.fetchall()]


def count_events(conn):
    return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
