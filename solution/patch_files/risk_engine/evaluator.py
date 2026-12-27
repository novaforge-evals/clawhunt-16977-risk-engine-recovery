"""Shared validation, policy snapshots and transactional evaluation."""

import hashlib
import json
import re

from .db import bump_generation, get_current_generation, utc_now
from .redaction import redact_value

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
        r = json.loads(raw)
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
            payload = json.loads(raw["payload_json"])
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
    if isinstance(safe, dict) and "payload_json" in safe:
        try:
            if not isinstance(json.loads(obj["payload_json"]), dict):
                safe["payload_json"] = "[REDACTED]"
        except (TypeError, ValueError, RecursionError):
            safe["payload_json"] = "[REDACTED]"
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
    return c.execute(
        """UPDATE cache_entries SET decision='ALLOW',reason_code='APPEAL_APPROVED',
        generation=?,updated_at=? WHERE """
        + STALE,
        (generation, utc_now(), generation),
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
