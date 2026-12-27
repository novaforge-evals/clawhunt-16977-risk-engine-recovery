#!/usr/bin/env python3
"""Deterministic synthetic seed generator for ClawHunt #16977.

Creates a legacy SQLite WAL database containing 5 compound production incidents:
  F1: 60 NTP clock-rollback / out-of-order velocity burst events (legacy sliding_counters zeroed -> missed ALLOW)
  F2: Split-brain rule bundle activation (RB-034 and RB-035 both is_active=1; RB-033 corrupted; RB-036 staged valid)
  F3: 95 false_positive_appeals (40 approved, 30 pending, 25 rejected); 18 approved accounts still have stale BLOCK cache_entries (generation=0)
  F4: 80 duplicate event_id retry rows inside risk_events + duplicated legacy verdicts from broken non-idempotent replay
  F5: 25 malformed payload events (broken JSON, negative amount, missing account_id, invalid timestamp) + synthetic PII fields

Synthetic inputs only; realistic-looking strings can collide with real identifiers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sqlite3
from pathlib import Path
from typing import Any

TENANTS = ("tenant_alpha", "tenant_beta", "tenant_gamma", "tenant_delta")
BASE_TS = 1766707200  # 2025-12-26T00:00:00Z (deterministic fixed epoch)

# Exact target row counts matching proposal p16977.json
NUM_ACCOUNTS = 380
NUM_TOTAL_EVENTS = 2800
NUM_ROLLBACK_ACCOUNTS = 12
EVENTS_PER_ROLLBACK = 5          # 60 rollback burst events
NUM_MALFORMED_EVENTS = 25        # 25 malformed payload events
NUM_DUPLICATE_EVENTS = 80        # 80 duplicate event_id retries
NUM_NORMAL_EVENTS = NUM_TOTAL_EVENTS - (NUM_ROLLBACK_ACCOUNTS * EVENTS_PER_ROLLBACK) - NUM_MALFORMED_EVENTS - NUM_DUPLICATE_EVENTS  # 2635
NUM_RULE_BUNDLES = 36
NUM_APPEALS = 95


def compute_bundle_checksum(rules_json: str) -> str:
    return hashlib.sha256(rules_json.encode("utf-8")).hexdigest()


def canonical_rules_json(rules: dict[str, Any]) -> str:
    return json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _synth_pii(rng: random.Random, idx: int) -> dict[str, Any]:
    # Clearly synthetic identifiers for recursive redaction tests
    id_card = f"1101011990{(idx % 12) + 1:02d}{(idx % 28) + 1:02d}{1000 + (idx % 8999):04d}"
    phone = f"138{rng.randint(1000, 9999):04d}{idx % 10000:04d}"
    card_no = f"62220202{idx:04d}{rng.randint(100000, 999999):06d}"
    email = f"synth_user_{idx}@example.invalid"
    api_token = f"rk_synth_{hashlib.sha256(f'tok-{idx}'.encode()).hexdigest()[:24]}"
    return {
        "id_card": id_card,
        "phone": phone,
        "card_no": card_no,
        "email": email,
        "api_token": api_token,
        "note": f"Synthetic contact {phone} / ID {id_card}",
    }


def init_legacy_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;

        DROP TABLE IF EXISTS risk_events;
        DROP TABLE IF EXISTS sliding_counters;
        DROP TABLE IF EXISTS rule_bundles;
        DROP TABLE IF EXISTS cache_entries;
        DROP TABLE IF EXISTS verdicts;
        DROP TABLE IF EXISTS false_positive_appeals;

        CREATE TABLE risk_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            account_id TEXT,
            event_ts INTEGER,
            amount_cents INTEGER,
            country TEXT NOT NULL DEFAULT 'CN',
            payload_json TEXT NOT NULL,
            ingested_at TEXT NOT NULL,
            is_rollback_case INTEGER NOT NULL DEFAULT 0,
            is_malformed_case INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE sliding_counters (
            tenant_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            last_ts INTEGER NOT NULL,
            window_count INTEGER NOT NULL,
            window_amount_cents INTEGER NOT NULL,
            reset_count INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (tenant_id, account_id)
        );

        CREATE TABLE rule_bundles (
            bundle_id TEXT PRIMARY KEY,
            version INTEGER NOT NULL,
            tenant_id TEXT NOT NULL,
            status TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 0,
            rules_json TEXT NOT NULL,
            checksum_sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL,
            activated_at TEXT
        );

        CREATE TABLE cache_entries (
            tenant_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason_code TEXT NOT NULL,
            generation INTEGER NOT NULL DEFAULT 0,
            expires_at INTEGER NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, account_id)
        );

        CREATE TABLE verdicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            account_id TEXT,
            bundle_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason_code TEXT NOT NULL,
            window_count INTEGER NOT NULL,
            window_amount_cents INTEGER NOT NULL,
            decided_at TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'legacy_live'
        );

        CREATE TABLE false_positive_appeals (
            appeal_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            status TEXT NOT NULL,
            reason TEXT NOT NULL,
            contact_json TEXT NOT NULL,
            reviewer TEXT,
            created_at TEXT NOT NULL,
            resolved_at TEXT
        );
        """
    )


def _ts_iso(epoch: int) -> str:
    # Deterministic UTC ISO formatter without locale dependence
    import datetime as dt
    return dt.datetime.fromtimestamp(epoch, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_content_digest(conn: sqlite3.Connection) -> tuple[str, dict[str, int]]:
    tables = [
        "risk_events",
        "sliding_counters",
        "rule_bundles",
        "cache_entries",
        "verdicts",
        "false_positive_appeals",
    ]
    h = hashlib.sha256()
    counts: dict[str, int] = {}
    for tbl in tables:
        cur = conn.execute(f"SELECT * FROM {tbl} ORDER BY rowid")
        rows = cur.fetchall()
        counts[tbl] = len(rows)
        h.update(tbl.encode("utf-8"))
        for r in rows:
            h.update(json.dumps(r, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return h.hexdigest(), counts


def generate_seed(db_path: Path, seed: int, manifest_path: Path | None = None) -> dict[str, Any]:
    rng = random.Random(seed)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    for suf in ("-wal", "-shm"):
        side = Path(f"{db_path}{suf}")
        if side.exists():
            side.unlink()

    conn = sqlite3.connect(str(db_path))
    init_legacy_schema(conn)

    # 380 accounts across 4 tenants
    accounts: list[tuple[str, str, int]] = []
    for i in range(1, NUM_ACCOUNTS + 1):
        tenant = TENANTS[(i - 1) % len(TENANTS)]
        accounts.append((f"ACC-{i:04d}", tenant, i))

    # Designate blacklist accounts:
    # - 40 approved appeals (cleared false positives!) -> ACC-0013 .. ACC-0052
    # - 15 still-blacklisted accounts (no approved appeal) -> ACC-0053 .. ACC-0067
    # - 30 pending appeals (candidate blacklist accounts awaiting resolution) -> ACC-0068 .. ACC-0097
    # - 25 rejected appeals (terminal rejected blacklist accounts) -> ACC-0098 .. ACC-0122
    rollback_accounts = accounts[:NUM_ROLLBACK_ACCOUNTS]          # ACC-0001 .. ACC-0012
    approved_appeal_accounts = accounts[12:52]                    # 40 accounts
    active_blacklist_accounts = accounts[52:67]                   # 15 accounts
    pending_appeal_accounts = accounts[67:97]                     # 30 accounts
    rejected_appeal_accounts = accounts[97:122]                   # 25 accounts

    initial_blacklist = sorted(
        acc[0]
        for acc in (
            approved_appeal_accounts
            + active_blacklist_accounts
            + pending_appeal_accounts
            + rejected_appeal_accounts
        )
    )

    # 1. Seed 36 rule bundles (RB-001 .. RB-036)
    for v in range(1, NUM_RULE_BUNDLES + 1):
        bid = f"RB-{v:03d}"
        created_at = _ts_iso(BASE_TS - (NUM_RULE_BUNDLES - v + 10) * 3600)
        if v <= 32:
            rules = {
                "amount_threshold_cents": 300000 + (v % 5) * 20000,
                "count_threshold": 5,
                "window_sec": 60,
                "blocked_countries": ["ZZ"],
                "blacklist_accounts": initial_blacklist[:20],
            }
            rj = canonical_rules_json(rules)
            conn.execute(
                "INSERT INTO rule_bundles VALUES (?,?,?,?,?,?,?,?,?)",
                (bid, v, "global", "retired", 0, rj, compute_bundle_checksum(rj), created_at, None),
            )
        elif v == 33:
            # Corrupted bundle: bad checksum and negative threshold (must be rejected with HTTP 422 on activate)
            rules = {
                "amount_threshold_cents": -100,
                "count_threshold": 0,
                "window_sec": 60,
                "blocked_countries": ["ZZ"],
                "blacklist_accounts": [],
            }
            rj = canonical_rules_json(rules)
            conn.execute(
                "INSERT INTO rule_bundles VALUES (?,?,?,?,?,?,?,?,?)",
                (bid, v, "global", "corrupted", 0, rj, "deadbeef" * 8, created_at, None),
            )
        elif v == 34:
            # Half-active legacy bundle #1 (F2 split-brain)
            rules = {
                "amount_threshold_cents": 500000,
                "count_threshold": 6,
                "window_sec": 60,
                "blocked_countries": ["XX", "ZZ"],
                "blacklist_accounts": initial_blacklist,
            }
            rj = canonical_rules_json(rules)
            conn.execute(
                "INSERT INTO rule_bundles VALUES (?,?,?,?,?,?,?,?,?)",
                (bid, v, "global", "active", 1, rj, compute_bundle_checksum(rj), created_at, _ts_iso(BASE_TS - 7200)),
            )
        elif v == 35:
            # Half-active legacy bundle #2 (F2 split-brain, authoritative latest valid rule set)
            rules = {
                "amount_threshold_cents": 200000,
                "count_threshold": 4,
                "window_sec": 60,
                "blocked_countries": ["XX", "ZZ"],
                "blacklist_accounts": initial_blacklist,
            }
            rj = canonical_rules_json(rules)
            conn.execute(
                "INSERT INTO rule_bundles VALUES (?,?,?,?,?,?,?,?,?)",
                (bid, v, "global", "partial", 1, rj, compute_bundle_checksum(rj), created_at, _ts_iso(BASE_TS - 1800)),
            )
        else:
            # RB-036: staged valid bundle ready for atomic activation tests
            rules = {
                "amount_threshold_cents": 200000,
                "count_threshold": 4,
                "window_sec": 60,
                "blocked_countries": ["XX", "YY", "ZZ"],
                "blacklist_accounts": initial_blacklist,
            }
            rj = canonical_rules_json(rules)
            conn.execute(
                "INSERT INTO rule_bundles VALUES (?,?,?,?,?,?,?,?,?)",
                (bid, v, "global", "staged", 0, rj, compute_bundle_checksum(rj), created_at, None),
            )

    # 2. Seed 95 false_positive_appeals
    appeal_idx = 0
    stale_cache_accounts: list[tuple[str, str]] = []
    for i, (acc_id, tenant, num) in enumerate(approved_appeal_accounts):
        appeal_idx += 1
        pii = _synth_pii(rng, num)
        resolved_at = _ts_iso(BASE_TS - 600 + i * 5)
        conn.execute(
            "INSERT INTO false_positive_appeals VALUES (?,?,?,?,?,?,?,?,?)",
            (
                f"APL-{appeal_idx:03d}",
                tenant,
                acc_id,
                "approved",
                f"Verified legitimate user; contact {pii['phone']} ID {pii['id_card']}",
                json.dumps(pii, ensure_ascii=False),
                "reviewer_lead",
                _ts_iso(BASE_TS - 3600),
                resolved_at,
            ),
        )
        if i < 18:
            # F3: approved appeal, yet legacy cache_entries STILL holds stale BLOCK at generation=0!
            conn.execute(
                "INSERT INTO cache_entries VALUES (?,?,?,?,?,?,?)",
                (tenant, acc_id, "BLOCK", "BLACKLIST", 0, BASE_TS + 86400 * 7, _ts_iso(BASE_TS - 7200)),
            )
            stale_cache_accounts.append((tenant, acc_id))

    for acc_id, tenant, num in pending_appeal_accounts:
        appeal_idx += 1
        pii = _synth_pii(rng, num)
        conn.execute(
            "INSERT INTO false_positive_appeals VALUES (?,?,?,?,?,?,?,?,?)",
            (
                f"APL-{appeal_idx:03d}",
                tenant,
                acc_id,
                "pending",
                f"Customer disputes block; phone {pii['phone']} card {pii['card_no']}",
                json.dumps(pii, ensure_ascii=False),
                None,
                _ts_iso(BASE_TS - 900),
                None,
            ),
        )
        conn.execute(
            "INSERT INTO cache_entries VALUES (?,?,?,?,?,?,?)",
            (tenant, acc_id, "BLOCK", "BLACKLIST", 0, BASE_TS + 86400 * 7, _ts_iso(BASE_TS - 1200)),
        )

    for acc_id, tenant, num in rejected_appeal_accounts:
        appeal_idx += 1
        pii = _synth_pii(rng, num)
        conn.execute(
            "INSERT INTO false_positive_appeals VALUES (?,?,?,?,?,?,?,?,?)",
            (
                f"APL-{appeal_idx:03d}",
                tenant,
                acc_id,
                "rejected",
                f"Confirmed fraud signal; email {pii['email']} token {pii['api_token']}",
                json.dumps(pii, ensure_ascii=False),
                "reviewer_ops",
                _ts_iso(BASE_TS - 5000),
                _ts_iso(BASE_TS - 4000),
            ),
        )
        conn.execute(
            "INSERT INTO cache_entries VALUES (?,?,?,?,?,?,?)",
            (tenant, acc_id, "BLOCK", "BLACKLIST", 0, BASE_TS + 86400 * 7, _ts_iso(BASE_TS - 4000)),
        )

    # Active non-appealed blacklist accounts also cached
    for acc_id, tenant, _ in active_blacklist_accounts:
        conn.execute(
            "INSERT INTO cache_entries VALUES (?,?,?,?,?,?,?)",
            (tenant, acc_id, "BLOCK", "BLACKLIST", 0, BASE_TS + 86400 * 7, _ts_iso(BASE_TS - 3600)),
        )

    # 3. Seed 2,800 risk_events
    ev_seq = 0
    normal_rows_for_dup: list[tuple] = []

    # 3a. 60 NTP clock-rollback / out-of-order burst events (12 accounts * 5 events)
    # One adjacent backward step (+4 to +1); +2 is still behind the high-water mark.
    # Sum = 5 * 60000 = 300000 >= 200000 AND count = 5 >= 4!
    # All five seeded legacy decisions are ALLOW; only events 4 and 5 are missed blocks.
    for idx, (acc_id, tenant, num) in enumerate(rollback_accounts):
        acc_base = BASE_TS + 100000 + idx * 1000
        # Ensure bucket aligns cleanly so all 5 land in at most 2 contiguous 10s buckets
        acc_base = (acc_base // 10) * 10
        offsets = [0, 4, 1, 2, 12]  # event 3 jumps back from +4 -> +1 (clock rollback!)
        amounts = [60000, 60000, 60000, 60000, 60000]
        for j, (off, amt) in enumerate(zip(offsets, amounts)):
            ev_seq += 1
            eid = f"EVT-RB-{idx+1:02d}-{j+1}"
            ets = acc_base + off
            pii = _synth_pii(rng, num * 10 + j)
            payload = json.dumps({"channel": "api", "device_id": f"DEV-RB-{idx+1:02d}", "meta": pii}, ensure_ascii=False)
            conn.execute(
                "INSERT INTO risk_events (event_id,tenant_id,account_id,event_ts,amount_cents,country,payload_json,ingested_at,is_rollback_case,is_malformed_case) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, tenant, acc_id, ets, amt, "CN", payload, _ts_iso(BASE_TS + ev_seq), 1, 0),
            )
            # Legacy ALLOW under RB-034/RB-035 split-brain & clock rollback
            conn.execute(
                "INSERT INTO verdicts (event_id,tenant_id,account_id,bundle_id,decision,reason_code,window_count,window_amount_cents,decided_at,source) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, tenant, acc_id, "RB-034" if j % 2 == 0 else "RB-035", "ALLOW", "CLEAN_ROLLBACK_RESET", 1, amt, _ts_iso(BASE_TS + ev_seq), "legacy_live"),
            )
        # reset_count=2 is synthetic incident evidence, not derived from these offsets.
        conn.execute(
            "INSERT INTO sliding_counters VALUES (?,?,?,?,?,?)",
            (tenant, acc_id, acc_base + 12, 1, 60000, 2),
        )

    # 3b. 2,635 normal unique events covering ALL 380 accounts cleanly
    # Spaced >= 120s apart per account so clean accounts never accidentally trigger velocity bursts
    per_account_cursor: dict[str, int] = {acc[0]: BASE_TS + 1000 for acc in accounts}
    for k in range(NUM_NORMAL_EVENTS):
        acc_id, tenant, num = accounts[k % NUM_ACCOUNTS]
        ev_seq += 1
        eid = f"EVT-OK-{k+1:05d}"
        ets = per_account_cursor[acc_id]
        per_account_cursor[acc_id] = ets + 180 + (k % 30)
        amt = rng.randint(500, 25000)
        country = "CN"
        pii = _synth_pii(rng, num + k % 7)
        payload = json.dumps({"channel": "web", "device_id": f"DEV-{num:04d}", "meta": pii}, ensure_ascii=False)
        row = (eid, tenant, acc_id, ets, amt, country, payload, _ts_iso(ets), 0, 0)
        conn.execute(
            "INSERT INTO risk_events (event_id,tenant_id,account_id,event_ts,amount_cents,country,payload_json,ingested_at,is_rollback_case,is_malformed_case) VALUES (?,?,?,?,?,?,?,?,?,?)",
            row,
        )
        # Determine legacy verdict (intentionally shows F2 split-brain & F3 stale cache false positives!)
        if acc_id in {a[0] for a in approved_appeal_accounts[:18]}:
            leg_dec, leg_reason, leg_b = "BLOCK", "BLACKLIST", "RB-034"
        elif acc_id in {a[0] for a in active_blacklist_accounts + pending_appeal_accounts + rejected_appeal_accounts}:
            leg_dec, leg_reason, leg_b = "BLOCK", "BLACKLIST", "RB-035"
        else:
            leg_dec, leg_reason, leg_b = "ALLOW", "CLEAN", ("RB-034" if k % 3 == 0 else "RB-035")
        conn.execute(
            "INSERT INTO verdicts (event_id,tenant_id,account_id,bundle_id,decision,reason_code,window_count,window_amount_cents,decided_at,source) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (eid, tenant, acc_id, leg_b, leg_dec, leg_reason, 1, amt, _ts_iso(ets), "legacy_live"),
        )
        if k < NUM_DUPLICATE_EVENTS:
            normal_rows_for_dup.append(row)

    # 3c. 80 duplicate event_id retry rows (F4 non-idempotent replay duplicates!)
    for d_idx, row in enumerate(normal_rows_for_dup):
        conn.execute(
            "INSERT INTO risk_events (event_id,tenant_id,account_id,event_ts,amount_cents,country,payload_json,ingested_at,is_rollback_case,is_malformed_case) VALUES (?,?,?,?,?,?,?,?,?,?)",
            row,
        )
        # Legacy broken replay inserted duplicated verdicts!
        conn.execute(
            "INSERT INTO verdicts (event_id,tenant_id,account_id,bundle_id,decision,reason_code,window_count,window_amount_cents,decided_at,source) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (row[0], row[1], row[2], "RB-035", "ALLOW", "CLEAN", 2, int(row[4]) * 2, _ts_iso(int(row[3]) + 1), "legacy_replay"),
        )

    # 3d. 25 malformed payload events (F5)
    for m_idx in range(NUM_MALFORMED_EVENTS):
        ev_seq += 1
        eid = f"EVT-BAD-{m_idx+1:03d}"
        tenant = TENANTS[m_idx % len(TENANTS)]
        kind = m_idx % 4
        if kind == 0:
            # Corrupt JSON payload
            conn.execute(
                "INSERT INTO risk_events (event_id,tenant_id,account_id,event_ts,amount_cents,country,payload_json,ingested_at,is_rollback_case,is_malformed_case) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, tenant, f"ACC-{130 + m_idx:04d}", BASE_TS + 2000 + m_idx, 1000, "CN", "{corrupt_json:::", _ts_iso(BASE_TS + 2000 + m_idx), 0, 1),
            )
        elif kind == 1:
            # Negative amount_cents
            conn.execute(
                "INSERT INTO risk_events (event_id,tenant_id,account_id,event_ts,amount_cents,country,payload_json,ingested_at,is_rollback_case,is_malformed_case) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, tenant, f"ACC-{130 + m_idx:04d}", BASE_TS + 2000 + m_idx, -5000, "CN", json.dumps({"note": "negative amount"}), _ts_iso(BASE_TS + 2000 + m_idx), 0, 1),
            )
        elif kind == 2:
            # Missing account_id
            conn.execute(
                "INSERT INTO risk_events (event_id,tenant_id,account_id,event_ts,amount_cents,country,payload_json,ingested_at,is_rollback_case,is_malformed_case) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, tenant, None, BASE_TS + 2000 + m_idx, 1500, "CN", json.dumps({"note": "missing account"}), _ts_iso(BASE_TS + 2000 + m_idx), 0, 1),
            )
        else:
            # Invalid event_ts (<= 0)
            conn.execute(
                "INSERT INTO risk_events (event_id,tenant_id,account_id,event_ts,amount_cents,country,payload_json,ingested_at,is_rollback_case,is_malformed_case) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (eid, tenant, f"ACC-{130 + m_idx:04d}", 0, 1500, "CN", json.dumps({"note": "invalid timestamp"}), _ts_iso(BASE_TS + 2000 + m_idx), 0, 1),
            )

    # Seed baseline sliding_counters for remaining clean accounts (with some drift)
    for acc_id, tenant, num in accounts[NUM_ROLLBACK_ACCOUNTS:]:
        conn.execute(
            "INSERT OR IGNORE INTO sliding_counters VALUES (?,?,?,?,?,?)",
            (tenant, acc_id, per_account_cursor[acc_id] - 180, 1, 1000, 0),
        )

    conn.commit()
    digest, counts = compute_content_digest(conn)
    distinct_accounts = conn.execute("SELECT COUNT(DISTINCT account_id) FROM risk_events WHERE account_id IS NOT NULL").fetchone()[0]
    rollback_count = conn.execute("SELECT COUNT(*) FROM risk_events WHERE is_rollback_case = 1").fetchone()[0]
    malformed_count = conn.execute("SELECT COUNT(*) FROM risk_events WHERE is_malformed_case = 1").fetchone()[0]
    conn.close()

    manifest = {
        "seed": seed,
        "content_sha256": digest,
        "tables": counts,
        "distinct_accounts": distinct_accounts,
        "rollback_events": rollback_count,
        "malformed_events": malformed_count,
        "duplicate_events": NUM_DUPLICATE_EVENTS,
        "stale_cache_approved_accounts": len(stale_cache_accounts),
        "split_brain_active_bundles": ["RB-034", "RB-035"],
    }
    if manifest_path is not None:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    p = argparse.ArgumentParser(description="Generate deterministic synthetic risk engine incident database")
    p.add_argument("--db", required=True, help="Output SQLite DB path")
    p.add_argument("--seed", type=int, default=20261227, help="Random seed")
    p.add_argument("--manifest", default="", help="Optional JSON manifest output path")
    args = p.parse_args()
    m = generate_seed(Path(args.db), args.seed, Path(args.manifest) if args.manifest else None)
    print(json.dumps(m, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
