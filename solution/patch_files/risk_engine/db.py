"""SQLite WAL database layer and target 14-table schema management."""

from __future__ import annotations

import datetime as dt
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DEFAULT_DB_PATH = "/app/data/risk_engine_fix.db"


def utc_now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db_path() -> Path:
    return Path(os.environ.get("RISK_DB_PATH", DEFAULT_DB_PATH))


def connect(db_path=None, *, readonly=False, timeout=2.0):
    path = Path(db_path) if db_path is not None else get_db_path()
    uri = path.resolve().as_uri() + ("?mode=ro" if readonly else "?mode=rw")
    conn = sqlite3.connect(uri, uri=True, timeout=timeout, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def transaction(conn, *, read=False):
    try:
        conn.execute("BEGIN" if read else "BEGIN IMMEDIATE")
        yield
        conn.commit()
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise


def exists(conn, table):
    return bool(
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
    )


def ensure_target_schema(conn: sqlite3.Connection) -> None:
    """Create all missing target tables and indexes idempotently without losing legacy rows."""
    if (
        exists(conn, "_epoch")
        and conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    ):
        return
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS _policies (
            generation INTEGER PRIMARY KEY, bundle TEXT NOT NULL, checksum TEXT NOT NULL,
            rules TEXT NOT NULL, approved TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS _bindings (
            event_id TEXT PRIMARY KEY, request_hash TEXT NOT NULL,
            response TEXT NOT NULL, source_id INTEGER UNIQUE
        );
        CREATE TABLE IF NOT EXISTS _live (
            seq INTEGER PRIMARY KEY, event_id TEXT UNIQUE, tenant_id TEXT, account_id TEXT,
            event_ts INTEGER, amount_cents INTEGER, country TEXT, generation INTEGER,
            request_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS _live_rejections (
            occurrence INTEGER PRIMARY KEY, event_id TEXT, tenant_id TEXT, reason TEXT, digest TEXT
        );
        CREATE TABLE IF NOT EXISTS monotonic_buckets (
            tenant_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            bucket_start INTEGER NOT NULL,
            event_count INTEGER NOT NULL,
            total_amount_cents INTEGER NOT NULL,
            max_event_ts INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, account_id, bucket_start)
        );

        CREATE TABLE IF NOT EXISTS bundle_activations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bundle_id TEXT NOT NULL,
            previous_bundle_id TEXT,
            version INTEGER NOT NULL,
            checksum_sha256 TEXT NOT NULL,
            status TEXT NOT NULL,
            activated_by TEXT NOT NULL,
            activated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS cache_generations (
            scope TEXT PRIMARY KEY,
            generation INTEGER NOT NULL,
            updated_at TEXT NOT NULL,
            reason TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS recovery_runs (
            run_id TEXT PRIMARY KEY,
            stage TEXT NOT NULL,
            status TEXT NOT NULL,
            batch_size INTEGER NOT NULL,
            processed_count INTEGER NOT NULL,
            quarantined_count INTEGER NOT NULL,
            duplicate_count INTEGER NOT NULL,
            diff_count INTEGER NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            summary_json TEXT
        );

        CREATE TABLE IF NOT EXISTS recovery_checkpoints (
            checkpoint_key TEXT PRIMARY KEY,
            last_event_id_rowid INTEGER NOT NULL,
            batch_size INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS replay_diffs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            account_id TEXT,
            legacy_decision TEXT,
            legacy_reason_code TEXT,
            legacy_bundle_id TEXT,
            new_decision TEXT NOT NULL,
            new_reason_code TEXT NOT NULL,
            new_bundle_id TEXT NOT NULL,
            diff_type TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (event_id)
        );

        CREATE TABLE IF NOT EXISTS quarantine_events (
            quarantine_id INTEGER PRIMARY KEY, event_id TEXT NOT NULL,
            source_rowid INTEGER UNIQUE,
            tenant_id TEXT,
            reason_code TEXT NOT NULL,
            raw_payload_hash TEXT NOT NULL,
            raw_excerpt_redacted TEXT NOT NULL,
            quarantined_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS idempotency_keys (
            idem_key TEXT PRIMARY KEY,
            request_hash TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            response_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            target_id TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS health_probes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            status TEXT NOT NULL,
            active_bundles_count INTEGER NOT NULL,
            quarantine_count INTEGER NOT NULL,
            stale_cache_count INTEGER NOT NULL,
            checks_json TEXT NOT NULL,
            probed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS _epoch (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL,
            boundary INTEGER NOT NULL, digest TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0
        );
        """
    )


def get_current_generation(conn: sqlite3.Connection) -> int:
    if not exists(conn, "cache_generations"):
        return 0
    row = conn.execute(
        "SELECT generation FROM cache_generations WHERE scope = 'global'"
    ).fetchone()
    return row[0] if row and type(row[0]) is int else 0


def bump_generation(
    conn: sqlite3.Connection, reason: str, now_ts: str | None = None
) -> int:
    ts = now_ts or utc_now()
    row = conn.execute(
        "SELECT generation FROM cache_generations WHERE scope = 'global'"
    ).fetchone()
    new_gen = (int(row["generation"]) + 1) if row else 1
    conn.execute(
        """
        INSERT INTO cache_generations (scope, generation, updated_at, reason)
        VALUES ('global', ?, ?, ?)
        ON CONFLICT(scope) DO UPDATE SET
            generation = excluded.generation,
            updated_at = excluded.updated_at,
            reason = excluded.reason
        """,
        (new_gen, ts, reason),
    )
    return new_gen
