"""Legacy replay script (non-idempotent, crashes on malformed JSON payloads)."""
from __future__ import annotations

import json
import sqlite3

from .evaluator import evaluate_event_legacy


def replay_all_legacy(conn: sqlite3.Connection) -> int:
    rows = conn.execute("SELECT * FROM risk_events ORDER BY id ASC").fetchall()
    processed = 0
    for r in rows:
        # BUG F5: Crashes on corrupt JSON or None account_id instead of quarantining!
        json.loads(r["payload_json"])
        evaluate_event_legacy(conn, dict(r))
        processed += 1
    return processed
