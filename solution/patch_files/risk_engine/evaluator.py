"""Shared validation, policy snapshots and transactional evaluation."""

import hashlib
import json
import re
import sqlite3
from datetime import datetime

from .db import bump_generation, get_current_generation, utc_now
from .redaction import decode_json, redact_value

LIMIT = 2**63 - 1
FIELDS = ["event_id", "tenant_id", "account_id", "event_ts", "amount_cents", "country"]
RULE_KEYS = {
    "amount_threshold_cents",
    "count_threshold",
    "window_sec",
    "blocked_countries",
    "blacklist_accounts",
}


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )


def digest(text):
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def label(s):
    return isinstance(s, str) and bool(s.strip())


def positive(x):
    return type(x) is int and 0 < x <= LIMIT


def parse_rules(row):
    if not row or not isinstance(row["rules_json"], str):
        return None
    raw = row["rules_json"]
    if digest(raw) != row["checksum_sha256"]:
        return None
    try:
        r = decode_json(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(r, dict) or set(r) != RULE_KEYS:
        return None
    if not positive(r["amount_threshold_cents"]) or not positive(r["count_threshold"]):
        return None
    if type(r["window_sec"]) is not int or r["window_sec"] != 60:
        return None
    if not isinstance(r["blocked_countries"], list) or not all(
        label(c) and re.fullmatch("[A-Z]{2}", c) for c in r["blocked_countries"]
    ):
        return None
    if not isinstance(r["blacklist_accounts"], list) or not all(
        map(label, r["blacklist_accounts"])
    ):
        return None
    return r


def normalize(raw):
    if not isinstance(raw, dict):
        return None, "INVALID_JSON"
    if not label(raw.get("event_id")) or not label(raw.get("tenant_id")):
        return None, "INVALID_EVENT"
    if not label(raw.get("account_id")):
        return None, "MISSING_ACCOUNT"
    if not positive(raw.get("event_ts")):
        return None, "INVALID_TIMESTAMP"
    amount = raw.get("amount_cents")
    if type(amount) is not int or amount > 2**62:
        return None, "INVALID_EVENT"
    if amount < 0:
        return None, "NEGATIVE_AMOUNT"
    country = raw.get("country", "CN")
    if not label(country) or not re.fullmatch("[a-zA-Z]{2}", country.strip()):
        return None, "INVALID_EVENT"
    try:
        if "payload_json" in raw:
            if not isinstance(raw["payload_json"], str):
                return None, "INVALID_JSON"
            payload = decode_json(raw["payload_json"])
            if "payload" in raw and canonical(payload) != canonical(raw["payload"]):
                return None, "INVALID_JSON"
        else:
            payload = raw.get("payload", {})
        if not isinstance(payload, dict):
            return None, "INVALID_JSON"
        canonical(payload).encode()
    except (ValueError, RecursionError, TypeError):
        return None, "INVALID_JSON"
    return {
        **{k: raw[k].strip() for k in FIELDS[:3]},
        "event_ts": raw["event_ts"],
        "country": country.strip().upper(),
        "amount_cents": amount,
        "payload": payload,
    }, None


def quarantine(raw):
    broken = isinstance(raw, bytes)
    h = digest(raw if broken else canonical(raw))
    obj = raw if isinstance(raw, dict) else {}
    eid = obj.get("event_id") if isinstance(obj.get("event_id"), str) else h
    tenant = obj.get("tenant_id") if isinstance(obj.get("tenant_id"), str) else None
    safe = redact_value(raw)
    return (
        eid,
        tenant,
        h,
        ("[REDACTED]" if broken else canonical(safe)[:500]),
    )


def reject(c, raw, reason, source=None):
    eid, tenant, h, excerpt = quarantine(raw)
    row = c.execute(
        """INSERT INTO quarantine_events(event_id,source_rowid,tenant_id,reason_code,
        raw_payload_hash,raw_excerpt_redacted,quarantined_at) VALUES(?,?,?,?,?,?,?)""",
        (eid, source, tenant, reason, h, excerpt, utc_now()),
    )
    if source is None:
        c.execute(
            "INSERT INTO _live_rejections VALUES(?,?,?,?,?)",
            (row.lastrowid, eid, tenant, reason, h),
        )
    else:
        c.execute(
            "INSERT INTO _source_quarantines VALUES(?,?)", (source, row.lastrowid)
        )


def audit(c, kind, actor, target, detail):
    c.execute(
        "INSERT INTO audit_events(event_type,actor,target_id,detail_json,created_at) VALUES(?,?,?,?,?)",
        (
            kind,
            redact_value(actor),
            redact_value(target),
            canonical(redact_value(detail)),
            utc_now(),
        ),
    )


APPROVED = """EXISTS (SELECT 1 FROM false_positive_appeals a WHERE a.status='approved'
 AND a.account_id=cache_entries.account_id AND a.tenant_id=cache_entries.tenant_id)"""
STALE = "(decision='BLOCK' OR generation<>?) AND " + APPROVED


def count_stale_cache(c):
    return c.execute(
        "SELECT count(*) FROM cache_entries WHERE " + STALE,
        (get_current_generation(c),),
    ).fetchone()[0]


def clear_cache(c, generation):
    # Materialize missing exemptions too, so deletion is distinguishable from a miss.
    return c.execute(
        """INSERT INTO cache_entries(tenant_id,account_id,decision,reason_code,
            generation,expires_at,updated_at)
        SELECT DISTINCT tenant_id,account_id,'ALLOW','APPEAL_APPROVED',?,0,?
        FROM false_positive_appeals WHERE status='approved'
        ON CONFLICT(tenant_id,account_id) DO UPDATE SET
            decision=excluded.decision, reason_code=excluded.reason_code,
            generation=excluded.generation, updated_at=excluded.updated_at
        WHERE decision<>'ALLOW' OR generation<>excluded.generation""",
        (generation, utc_now()),
    ).rowcount


def approvals(c):
    return canonical(
        [
            list(r)
            for r in c.execute("""SELECT DISTINCT tenant_id,account_id FROM
        false_positive_appeals WHERE status='approved' ORDER BY 1,2""")
        ]
    )


def advance(c, bundle, reason):
    if get_current_generation(c) >= LIMIT:
        raise ValueError("generation exhausted")
    gen = bump_generation(c, reason)
    c.execute(
        "INSERT INTO _policies VALUES(?,?,?,?,?)",
        (
            gen,
            bundle["bundle_id"],
            bundle["checksum_sha256"],
            bundle["rules_json"],
            approvals(c),
        ),
    )
    clear_cache(c, gen)
    return gen


def activate(c, target, previous, actor, kind):
    now = utc_now()
    c.execute("UPDATE rule_bundles SET is_active=0,status='retired' WHERE is_active=1")
    bid = target["bundle_id"]
    c.execute(
        "UPDATE rule_bundles SET is_active=1,status='active',activated_at=? WHERE bundle_id=?",
        (now, bid),
    )
    c.execute(
        """INSERT INTO bundle_activations(bundle_id,previous_bundle_id,version,checksum_sha256,
              status,activated_by,activated_at) VALUES(?,?,?,?,?,?,?)""",
        (
            bid,
            previous,
            target["version"],
            target["checksum_sha256"],
            kind,
            redact_value(actor),
            now,
        ),
    )
    gen = advance(c, target, kind)
    out = {
        "activated_bundle_id": bid,
        "previous_bundle_id": previous,
        "version": target["version"],
        "cache_generation": gen,
        "active_bundles_count": 1,
    }
    audit(c, kind, actor, bid, out)
    return out


def current(c):
    rows = c.execute("SELECT * FROM rule_bundles WHERE is_active=1").fetchall()
    gen = get_current_generation(c)
    policy = c.execute(
        "SELECT * FROM _policies ORDER BY generation DESC LIMIT 1"
    ).fetchone()
    if (
        len(rows) != 1
        or not parse_rules(rows[0])
        or not policy
        or not positive(gen)
        or (
            gen,
            rows[0]["bundle_id"],
            rows[0]["checksum_sha256"],
            rows[0]["rules_json"],
            approvals(c),
        )
        != tuple(policy)
    ):
        raise RuntimeError("POLICY_MISMATCH")
    return rows[0], gen


def appeals_digest(c):
    return digest(approvals(c))


def boundary(c):
    return c.execute("SELECT coalesce(max(id),0) FROM risk_events").fetchone()[0]


def source_seq(c):
    triggers = c.execute(
        """SELECT count(*) FROM sqlite_master WHERE type='trigger' AND tbl_name='risk_events'
        AND name IN ('_trg_re_ins','_trg_re_upd','_trg_re_del')"""
    ).fetchone()[0]
    guard = c.execute("SELECT source_seq FROM _epoch_guard WHERE id=1").fetchone()
    if triggers != 3 or not guard or type(guard[0]) is not int:
        raise RuntimeError("SOURCE_GUARD_INVALID")
    return guard[0]


def check_epoch(c, ep, *, online=False):
    if not ep or source_seq(c) != ep["source_seq"] or boundary(c) != ep["boundary"]:
        raise RuntimeError("INPUT_CHANGED")
    bundle, gen = current(c)
    identity = (bundle["bundle_id"], bundle["version"], bundle["checksum_sha256"])
    activation = c.execute(
        "SELECT bundle_id,version,checksum_sha256 FROM bundle_activations ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not activation or tuple(activation) != identity or bundle["status"] != "active":
        raise RuntimeError("INVALID_ACTIVATION")
    # Only online operations may use a newer, legitimately advanced policy.
    if not (online and gen > ep["generation"]) and (
        gen != ep["generation"]
        or identity != (ep["bundle_id"], ep["bundle_version"], ep["bundle_checksum"])
        or appeals_digest(c) != ep["appeals_digest"]
    ):
        raise RuntimeError("EPOCH_CHANGED")
    return bundle, gen


def timestamp(value):
    if not isinstance(value, str) or len(value) <= 10:
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def valid_checkpoint(c, end):
    row = c.execute(
        "SELECT * FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'"
    ).fetchone()
    return bool(
        row
        and row["last_event_id_rowid"] == end
        and positive(row["batch_size"])
        and timestamp(row["updated_at"])
    )


def cache_coherent(c, gen, refresh=None):
    # A new evaluation refreshes its own existing stale entry on a cache miss.
    # Missing exemptions and stale entries for other accounts still fail closed.
    tenant, account = (
        (refresh["tenant_id"], refresh["account_id"]) if refresh else (None, None)
    )
    return not c.execute(
        """SELECT 1 FROM false_positive_appeals a
        LEFT JOIN cache_entries e USING(tenant_id,account_id)
        WHERE a.status='approved' AND (e.decision IS NOT 'ALLOW' OR e.generation IS NOT ?)
        AND (e.tenant_id IS NULL OR e.tenant_id IS NOT ? OR e.account_id IS NOT ?)
        LIMIT 1""",
        (gen, tenant, account),
    ).fetchone()


REQUIRED_TABLES = frozenset(
    """
    risk_events monotonic_buckets rule_bundles bundle_activations cache_generations
    verdicts false_positive_appeals recovery_runs recovery_checkpoints replay_diffs
    quarantine_events idempotency_keys audit_events health_probes cache_entries
    _epoch _epoch_guard _source_quarantines _bindings _live _live_rejections
    _policies _legacy_verdicts_snapshot
""".split()
)


def ready(c, *, refresh=None):
    if not REQUIRED_TABLES.issubset(
        {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    ):
        return False
    try:
        ep = c.execute("SELECT * FROM _epoch").fetchone()
        if not ep or ep["completed"] != 1 or not valid_checkpoint(c, ep["boundary"]):
            return False
        _, gen = check_epoch(c, ep, online=True)
        if not cache_coherent(c, gen, refresh):
            return False
        completed = False
        for row in c.execute(
            "SELECT * FROM recovery_runs WHERE stage='replay' AND status='completed'"
        ):
            summary = decode_json(row["summary_json"])
            if not (
                timestamp(row["finished_at"])
                and positive(row["batch_size"])
                and summary["run_id"] == row["run_id"]
                and summary["status"] == "completed"
                and summary["checkpoint_rowid"]
                == summary["max_event_rowid"]
                == ep["boundary"]
                and all(
                    summary[k] == row[k]
                    for k in (
                        "processed_count",
                        "quarantined_count",
                        "duplicate_count",
                        "diff_count",
                    )
                )
            ):
                return False
            completed = True
        return completed
    except (
        sqlite3.Error,
        RuntimeError,
        LookupError,
        TypeError,
        ValueError,
        RecursionError,
    ):
        return False


def blacklist(c, tenant, account, rules, gen, ts):
    cleared = c.execute(
        """SELECT 1 FROM false_positive_appeals WHERE tenant_id=? AND account_id=?
        AND status='approved' LIMIT 1""",
        (tenant, account),
    ).fetchone()
    blocked = account in rules["blacklist_accounts"] and not cleared
    decision = "BLOCK" if blocked else "ALLOW"
    # A hit may save a cache write but can never change the policy decision.
    hit = c.execute(
        """SELECT decision FROM cache_entries WHERE tenant_id=? AND account_id=?
        AND generation=? AND expires_at>=?""",
        (tenant, account, gen, ts),
    ).fetchone()
    if not hit or hit[0] != decision:
        c.execute(
            """UPDATE cache_entries SET decision=?,reason_code=?,generation=?,expires_at=?,updated_at=?
            WHERE tenant_id=? AND account_id=?""",
            (
                decision,
                "BLACKLIST" if blocked else "CLEAR",
                gen,
                min(ts + 600, LIMIT),
                utc_now(),
                tenant,
                account,
            ),
        )
    return blocked


def evaluate(c, event, bundle, rules, gen, source_id=None):
    eid, t, a, ts, amount, country = (event[k] for k in FIELDS)
    start = ts // 10 * 10
    window = c.execute(
        """SELECT event_count,total_amount_cents FROM monotonic_buckets
        WHERE tenant_id=? AND account_id=? AND bucket_start BETWEEN ? AND ?""",
        (t, a, start - 50, start),
    ).fetchall()
    count = 1 + sum(r[0] for r in window)
    total = amount + sum(r[1] for r in window)
    if total > LIMIT or count > LIMIT:
        raise OverflowError
    c.execute(
        """INSERT INTO monotonic_buckets VALUES(?,?,?,1,?,?)
        ON CONFLICT(tenant_id,account_id,bucket_start) DO UPDATE SET
        event_count=event_count+1,total_amount_cents=total_amount_cents+excluded.total_amount_cents,
        max_event_ts=max(max_event_ts,excluded.max_event_ts)""",
        (t, a, start, amount, ts),
    )
    if blacklist(c, t, a, rules, gen, ts):
        reason = "BLACKLIST"
    elif country in rules["blocked_countries"]:
        reason = "BLOCKED_COUNTRY"
    elif total >= rules["amount_threshold_cents"]:
        reason = "VELOCITY_AMOUNT"
    elif count >= rules["count_threshold"]:
        reason = "VELOCITY_COUNT"
    else:
        reason = "CLEAN"
    out = {
        "event_id": eid,
        "tenant_id": t,
        "account_id": a,
        "bundle_id": bundle["bundle_id"],
        "decision": "ALLOW" if reason == "CLEAN" else "BLOCK",
        "reason_code": reason,
        "window_count": count,
        "window_amount_cents": total,
        "decided_at": utc_now(),
    }
    c.execute(
        """INSERT INTO verdicts(event_id,tenant_id,account_id,bundle_id,decision,reason_code,
        window_count,window_amount_cents,decided_at,source) VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (
            *out.values(),
            "recovered_replay" if source_id is not None else "recovered_live",
        ),
    )
    out.update(cache_generation=gen, idempotent_replay=False)
    h = digest(canonical(event))
    c.execute(
        "INSERT INTO _bindings VALUES(?,?,?,?)", (eid, h, canonical(out), source_id)
    )
    if source_id is None:
        c.execute(
            "INSERT INTO _live VALUES(NULL,?,?,?,?,?,?,?,?)",
            (eid, t, a, ts, amount, country, gen, h),
        )
    return out
