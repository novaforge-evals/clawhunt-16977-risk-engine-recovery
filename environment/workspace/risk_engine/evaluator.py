"""Legacy risk evaluator (contains F1 clock rollback reset, F2 split-brain bundle read, F3 stale cache)."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
from typing import Any


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def evaluate_event_legacy(conn: sqlite3.Connection, event: dict[str, Any]) -> dict[str, Any]:
    tenant_id = str(event.get("tenant_id") or "")
    account_id = str(event.get("account_id") or "")
    event_ts = int(event.get("event_ts") or 0)
    amount_cents = int(event.get("amount_cents") or 0)
    country = str(event.get("country") or "CN").upper()
    event_id = str(event.get("event_id") or "")

    # BUG F2: Picks arbitrary active bundle when multiple are is_active=1 (split-brain)
    bundle = conn.execute(
        "SELECT * FROM rule_bundles WHERE is_active = 1 ORDER BY version ASC LIMIT 1"
    ).fetchone()
    if bundle is None:
        raise RuntimeError("No active rule bundle found")
    rules = json.loads(bundle["rules_json"])

    # BUG F3: Blindly trusts stale cache_entries without checking cache generation!
    cached = conn.execute(
        "SELECT decision, reason_code FROM cache_entries WHERE tenant_id = ? AND account_id = ?",
        (tenant_id, account_id),
    ).fetchone()
    if cached and cached["decision"] == "BLOCK":
        dec, reason = cached["decision"], cached["reason_code"]
        cnt, total_amt = 1, amount_cents
    else:
        # BUG F1: Legacy sliding counter resets to zero whenever event_ts < last_ts (NTP clock rollback!)
        sc = conn.execute(
            "SELECT last_ts, window_count, window_amount_cents, reset_count FROM sliding_counters WHERE tenant_id = ? AND account_id = ?",
            (tenant_id, account_id),
        ).fetchone()
        if sc is None:
            cnt, total_amt, resets = 1, amount_cents, 0
        elif event_ts < int(sc["last_ts"]):
            cnt, total_amt, resets = 1, amount_cents, int(sc["reset_count"]) + 1
        elif event_ts - int(sc["last_ts"]) > int(rules.get("window_sec", 60)):
            cnt, total_amt, resets = 1, amount_cents, int(sc["reset_count"])
        else:
            cnt = int(sc["window_count"]) + 1
            total_amt = int(sc["window_amount_cents"]) + amount_cents
            resets = int(sc["reset_count"])

        conn.execute(
            """
            INSERT INTO sliding_counters (tenant_id, account_id, last_ts, window_count, window_amount_cents, reset_count)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(tenant_id, account_id) DO UPDATE SET
                last_ts=excluded.last_ts,
                window_count=excluded.window_count,
                window_amount_cents=excluded.window_amount_cents,
                reset_count=excluded.reset_count
            """,
            (tenant_id, account_id, event_ts, cnt, total_amt, resets),
        )

        if country in set(rules.get("blocked_countries") or []):
            dec, reason = "BLOCK", "BLOCKED_COUNTRY"
        elif total_amt >= int(rules.get("amount_threshold_cents", 200000)):
            dec, reason = "BLOCK", "VELOCITY_AMOUNT"
        elif cnt >= int(rules.get("count_threshold", 4)):
            dec, reason = "BLOCK", "VELOCITY_COUNT"
        else:
            dec, reason = "ALLOW", "CLEAN"

    # BUG F4: Non-idempotent insert — duplicates verdicts on retry!
    decided_at = _utc_now()
    conn.execute(
        "INSERT INTO verdicts (event_id,tenant_id,account_id,bundle_id,decision,reason_code,window_count,window_amount_cents,decided_at,source) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (event_id, tenant_id, account_id, bundle["bundle_id"], dec, reason, cnt, total_amt, decided_at, "legacy_live"),
    )
    conn.commit()
    return {
        "event_id": event_id,
        "tenant_id": tenant_id,
        "account_id": account_id,
        "bundle_id": bundle["bundle_id"],
        "decision": dec,
        "reason_code": reason,
        "window_count": cnt,
        "window_amount_cents": total_amt,
        "decided_at": decided_at,
    }
