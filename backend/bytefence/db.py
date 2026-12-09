"""SQLite 连接与表结构。库路径由环境变量 BYTEFENCE_DB 指定。"""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role_name TEXT NOT NULL,
  bench_lane TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES users(username),
  issued_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sample_catalog (
  id INTEGER PRIMARY KEY,
  sample_code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  kind TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  hex_preview TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS decode_sessions (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  operator_name TEXT NOT NULL,
  opened_at TEXT NOT NULL,
  closed_at TEXT,
  status TEXT NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS ingest_buffer (
  session_code TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  raw_bytes BLOB NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (session_code, stream_id)
);

CREATE TABLE IF NOT EXISTS official_records (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL REFERENCES decode_sessions(session_code),
  record_id TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  decoded_at TEXT NOT NULL,
  container_version INTEGER NOT NULL,
  official INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS isolated_drafts (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL,
  reason TEXT NOT NULL,
  hex_preview TEXT NOT NULL,
  isolated_at TEXT NOT NULL,
  byte_len INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ingest_rejects (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  rejected_at TEXT NOT NULL,
  byte_len INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_stability_log (
  id INTEGER PRIMARY KEY,
  captured_at TEXT NOT NULL,
  decode_heap_kb REAL NOT NULL,
  peak_heap_kb REAL NOT NULL,
  samples_decoded INTEGER NOT NULL,
  rejects_count INTEGER NOT NULL,
  budget_green INTEGER NOT NULL DEFAULT 0,
  ttfb_ms REAL NOT NULL,
  notes TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_records_session ON official_records (session_code, decoded_at);
CREATE INDEX IF NOT EXISTS idx_drafts_session ON isolated_drafts (session_code, isolated_at);
CREATE INDEX IF NOT EXISTS idx_reject_session ON ingest_rejects (session_code, rejected_at);
CREATE INDEX IF NOT EXISTS idx_decode_open ON decode_sessions (status, opened_at);

-- 切口 6（bytefence-06）：大小端长度误读治理台账与确认窗
CREATE TABLE IF NOT EXISTS endian_trap_cases (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL,
  sample_code TEXT NOT NULL DEFAULT '',
  frame_sha256 TEXT NOT NULL,
  hex_body TEXT NOT NULL,
  length_field_hex TEXT NOT NULL DEFAULT '',
  len_be INTEGER NOT NULL DEFAULT 0,
  len_le INTEGER NOT NULL DEFAULT 0,
  trap_kind TEXT NOT NULL DEFAULT '',
  verdict_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'quarantined',
  draft_id INTEGER,
  reject_id INTEGER,
  window_id INTEGER,
  created_at TEXT NOT NULL,
  adjudicated_at TEXT,
  UNIQUE(session_code, frame_sha256)
);

CREATE TABLE IF NOT EXISTS endian_confirm_window (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL,
  case_id INTEGER,
  frame_sha256 TEXT NOT NULL,
  sample_code TEXT NOT NULL DEFAULT '',
  endian TEXT NOT NULL DEFAULT 'big',
  status TEXT NOT NULL DEFAULT 'confirmed',
  fingerprint TEXT NOT NULL DEFAULT '',
  normalized INTEGER NOT NULL DEFAULT 0,
  record_ids_json TEXT NOT NULL DEFAULT '[]',
  records_json TEXT NOT NULL DEFAULT '[]',
  official_ids_json TEXT NOT NULL DEFAULT '[]',
  replay_count INTEGER NOT NULL DEFAULT 0,
  last_replay_ms REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(session_code, frame_sha256)
);

CREATE TABLE IF NOT EXISTS endian_replay_log (
  id INTEGER PRIMARY KEY,
  session_code TEXT NOT NULL,
  case_id INTEGER,
  frame_sha256 TEXT NOT NULL,
  path TEXT NOT NULL DEFAULT 'canonical-be',
  replay_ms REAL NOT NULL,
  budget_ms REAL NOT NULL,
  within_budget INTEGER NOT NULL DEFAULT 1,
  equivalent INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_endian_cases_session ON endian_trap_cases (session_code, created_at);
CREATE INDEX IF NOT EXISTS idx_endian_window_session ON endian_confirm_window (session_code, updated_at);
CREATE INDEX IF NOT EXISTS idx_endian_replay_session ON endian_replay_log (session_code, created_at);
"""


def db_path() -> Path:
    raw = os.environ.get("BYTEFENCE_DB")
    if raw:
        return Path(raw)
    return ROOT / "data" / "bytefence.sqlite"


def connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def one(conn: sqlite3.Connection, sql: str, params: tuple = ()):
    return conn.execute(sql, params).fetchone()


def all_rows(conn: sqlite3.Connection, sql: str, params: tuple = ()):
    return conn.execute(sql, params).fetchall()


def as_bool(value) -> bool:
    return bool(value)


def num(value, places: int = 2):
    if value is None:
        return None
    return round(float(value), places)


@contextmanager
def session():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()