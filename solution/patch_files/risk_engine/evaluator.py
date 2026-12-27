"""Shared validation, policy snapshots and transactional evaluation."""

import hashlib
import json
import re
import sqlite3
from datetime import UTC, datetime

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


def fingerprint(c):
    h = hashlib.sha256()
    for r in c.execute("SELECT * FROM risk_events ORDER BY id"):
        h.update(canonical(tuple(r)).encode())
    return h.hexdigest()


def check_source(c, ep):
    if ep and (
        boundary(c) != ep["boundary"]
        or fingerprint(c) != ep["digest"]
        or guard(c)["source_seq"] != ep["source_seq"]
    ):
        raise RuntimeError("INPUT_CHANGED")


def advance(c, bundle, reason):
    check_source(c, c.execute("SELECT * FROM _epoch").fetchone())
    if get_current_generation(c) >= LIMIT:
        raise ValueError("generation exhausted")
    gen = bump_generation(c, reason)
    approved = approvals(c)
    # Index the exact policy snapshot for point lookups, never enumerate appeals
    # or deserialize the full policy's exemption list on the batch path.
    c.execute("DELETE FROM _exemptions")
    c.executemany("INSERT INTO _exemptions VALUES(?,?)", json.loads(approved))
    c.execute(
        "INSERT INTO _policies VALUES(?,?,?,?,?,?)",
        (
            gen,
            bundle["bundle_id"],
            bundle["checksum_sha256"],
            bundle["rules_json"],
            guard(c)["appeals_seq"],
            approved,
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


def current(c, revision=None):
    if revision is None:
        revision = guard(c)
    rows = c.execute("SELECT * FROM rule_bundles WHERE is_active=1").fetchall()
    gen = get_current_generation(c)
    policy = c.execute(
        """SELECT generation,bundle,checksum,rules,appeals_seq FROM _policies
        ORDER BY generation DESC LIMIT 1"""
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
            revision["appeals_seq"],
        )
        != tuple(policy)
    ):
        raise RuntimeError("POLICY_MISMATCH")
    return rows[0], gen


def appeals_digest(c):
    return digest(approvals(c))


def boundary(c):
    return c.execute("SELECT coalesce(max(id),0) FROM risk_events").fetchone()[0]


def guard(c):
    triggers = c.execute(
        """SELECT count(*) FROM sqlite_master WHERE type='trigger' AND (
        (tbl_name='risk_events' AND name IN ('_trg_re_ins','_trg_re_upd','_trg_re_del'))
        OR (tbl_name='false_positive_appeals' AND name IN ('_trg_fpa_ins','_trg_fpa_upd','_trg_fpa_del')))"""
    ).fetchone()[0]
    row = c.execute(
        "SELECT source_seq,appeals_seq FROM _epoch_guard WHERE id=1"
    ).fetchone()
    if triggers != 6 or not row or any(type(v) is not int for v in row):
        raise RuntimeError("INVALID_GUARD")
    return row


def check_epoch(c, ep, *, online=False):
    revision = guard(c)
    if not ep or revision["source_seq"] != ep["source_seq"]:
        raise RuntimeError("INPUT_CHANGED")
    bundle, gen = current(c, revision)
    identity = (bundle["bundle_id"], bundle["version"], bundle["checksum_sha256"])
    activation = c.execute(
        "SELECT bundle_id,version,checksum_sha256 FROM bundle_activations ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not activation or tuple(activation) != identity or bundle["status"] != "active":
        raise RuntimeError("INVALID_ACTIVATION")
    # Only completed epochs can follow legitimate policy changes.
    if not (online and gen > ep["generation"]) and (
        gen != ep["generation"]
        or identity != (ep["bundle_id"], ep["bundle_version"], ep["bundle_checksum"])
        or (not online and revision["appeals_seq"] != ep["appeals_seq"])
    ):
        raise RuntimeError("EPOCH_CHANGED")
    return bundle, gen


def instant(value):
    if not isinstance(value, str) or len(value) <= 10:
        raise ValueError("INVALID_TIMESTAMP")
    t = datetime.fromisoformat(value)
    return t.astimezone(UTC) if t.tzinfo else t.replace(tzinfo=UTC)


COUNTERS = ("processed_count", "quarantined_count", "duplicate_count", "diff_count")


def committed_counts(row):
    return canonical({k: row[k] for k in COUNTERS})


def valid_checkpoint(c, ep):
    row = c.execute(
        "SELECT * FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'"
    ).fetchone()
    pos, size = ep["committed_cursor"], ep["committed_batch_size"]
    if row:
        if row["last_event_id_rowid"] != pos or not positive(row["batch_size"]):
            return False
        instant(row["updated_at"])
    if pos == 0:
        return (
            size == 0
            and ep["committed_run"] is None
            and (row is not None or not ep["completed"])
        )
    if not row or not positive(size) or row["batch_size"] != size:
        return False
    run = c.execute(
        "SELECT * FROM recovery_runs WHERE stage='replay' AND run_id=?",
        (ep["committed_run"],),
    ).fetchone()
    if (
        not run
        or run["batch_size"] != size
        or (run["status"] == "completed") != bool(ep["completed"])
        or committed_counts(run) != ep["committed_counts"]
    ):
        return False
    try:
        summary = decode_json(run["summary_json"])
        return (
            summary["run_id"] == ep["committed_run"]
            and summary["checkpoint_rowid"] == pos
            and summary["max_event_rowid"] == ep["boundary"]
            and committed_counts(summary) == ep["committed_counts"]
        )
    except (LookupError, TypeError, ValueError, RecursionError):
        return False


def cache_coherent(c, gen):
    return not c.execute(
        """SELECT 1 FROM false_positive_appeals a
        LEFT JOIN cache_entries e USING(tenant_id,account_id)
        WHERE a.status='approved' AND (e.decision IS NOT 'ALLOW' OR e.generation IS NOT ?)
        LIMIT 1""",
        (gen,),
    ).fetchone()


REQUIRED_TABLES = frozenset(
    """
    risk_events monotonic_buckets rule_bundles bundle_activations cache_generations
    verdicts false_positive_appeals recovery_runs recovery_checkpoints replay_diffs
    quarantine_events idempotency_keys audit_events health_probes cache_entries
    _epoch _epoch_guard _source_quarantines _bindings _live _live_rejections
    _policies _exemptions _legacy_verdicts_snapshot
""".split()
)


def recovery_ready(c):
    if not REQUIRED_TABLES.issubset(
        {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    ):
        return False
    try:
        ep = c.execute("SELECT * FROM _epoch").fetchone()
        if (
            not ep
            or ep["completed"] != 1
            or ep["committed_cursor"] != ep["boundary"]
            or not valid_checkpoint(c, ep)
        ):
            return False
        check_epoch(c, ep, online=True)
        completed = False
        for row in c.execute(
            "SELECT * FROM recovery_runs WHERE stage='replay' AND status='completed'"
        ):
            size = row["batch_size"]
            if not positive(size) or instant(row["started_at"]) > instant(
                row["finished_at"]
            ):
                return False
            n = sum(row[k] for k in COUNTERS[:3])
            expected = dict(
                run_id=row["run_id"],
                status="completed",
                checkpoint_rowid=ep["boundary"],
                max_event_rowid=ep["boundary"],
                batches_run=(n + size - 1) // size,
                **{k: row[k] for k in COUNTERS},
            )
            if canonical(decode_json(row["summary_json"])) != canonical(expected):
                return False
            completed = True
        return completed
    except (
        sqlite3.Error,
        OverflowError,
        RuntimeError,
        LookupError,
        TypeError,
        ValueError,
        RecursionError,
    ):
        return False


def ready(c):
    return recovery_ready(c) and cache_coherent(c, get_current_generation(c))


def blacklist(c, tenant, account, rules, gen, ts):
    cleared = c.execute(
        "SELECT 1 FROM _exemptions WHERE tenant_id=? AND account_id=?",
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
