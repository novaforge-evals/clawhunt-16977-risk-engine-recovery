"""Independent reconstruction: never rely on observed verdicts or bucket aggregates as input."""

import json
import sqlite3
from collections import defaultdict

from .evaluator import (
    LIMIT,
    canonical,
    count_stale_cache,
    current,
    digest,
    normalize,
    parse_rules,
)
from .recovery import fingerprint, ready


def check_state(c, report):
    errors = report["errors"]

    def check(ok, name):
        if not ok:
            errors.append(name)

    ep = c.execute("SELECT * FROM _epoch").fetchone()
    check(ready(c) and ep["digest"] == fingerprint(c), "INCOMPLETE")
    check(c.execute("PRAGMA journal_mode").fetchone()[0] == "wal", "WAL")
    report["active_bundles_count"] = c.execute(
        "SELECT count(*) FROM rule_bundles WHERE is_active=1"
    ).fetchone()[0]
    active, generation = current(c)
    check(active["status"] == "active", "STATUS")
    policies = {}
    for p in c.execute("SELECT * FROM _policies ORDER BY generation"):
        rules = parse_rules(
            {"rules_json": p["rules"], "checksum_sha256": p["checksum"]}
        )
        check(bool(rules), "RULE_SCHEMA")
        policies[p["generation"]] = (
            p["bundle"],
            rules,
            set(map(tuple, json.loads(p["approved"]))),
        )
    check(
        min(policies) == ep["generation"]
        and len(policies) == generation - ep["generation"] + 1,
        "GENERATION",
    )
    history = c.execute(
        "SELECT * FROM bundle_activations ORDER BY id DESC LIMIT 1"
    ).fetchone()
    check(
        history
        and (history["bundle_id"], history["checksum_sha256"], history["version"])
        == (active["bundle_id"], active["checksum_sha256"], active["version"]),
        "HISTORY",
    )
    report["stale_cache_count"] = count_stale_cache(c)
    check(not report["stale_cache_count"], "CACHE")
    legacy = {
        r[0]: tuple(r)[1:]
        for r in c.execute(
            "SELECT event_id,decision,reason_code,bundle_id FROM _legacy_verdicts_snapshot"
        )
    }
    buckets = defaultdict(lambda: [0, 0, 0])
    verdicts = {}
    bindings = {}
    bad = set()
    changes = set()
    rollback = set()

    def add(e, g, source, h):
        eid = e["event_id"]
        t, a, ts, n = e["tenant_id"], e["account_id"], e["event_ts"], e["amount_cents"]
        b = ts - ts % 10
        slots = [buckets[k] for i in range(6) if (k := (t, a, b - 10 * i)) in buckets]
        count = 1 + sum(x[0] for x in slots)
        amount = n + sum(x[1] for x in slots)
        if amount > LIMIT:
            return False
        x = buckets[t, a, b]
        x[:] = x[0] + 1, x[1] + n, max(ts, x[2])
        bid, r, approved = policies[g]
        tests = [
            (a in r["blacklist_accounts"] and (t, a) not in approved, "BLACKLIST"),
            (e["country"] in r["blocked_countries"], "BLOCKED_COUNTRY"),
            (amount >= r["amount_threshold_cents"], "VELOCITY_AMOUNT"),
            (count >= r["count_threshold"], "VELOCITY_COUNT"),
        ]
        why = next((code for yes, code in tests if yes), "CLEAN")
        dec = "ALLOW" if why == "CLEAN" else "BLOCK"
        verdicts[eid] = (
            t,
            a,
            bid,
            dec,
            why,
            count,
            amount,
            "recovered_live" if source is None else "recovered_replay",
        )
        bindings[eid] = (source, h, g)
        if source is not None:
            prev = legacy.get(eid, (None, None, None))
            if prev[0] != dec or prev[2] != bid:
                kind = {
                    ("BLOCK", "ALLOW"): "FALSE_POSITIVE_CLEARED",
                    ("ALLOW", "BLOCK"): "MISSED_BLOCK",
                }.get(
                    (prev[0], dec),
                    "BUNDLE_ALIGNED" if prev[0] == dec else "DECISION_CHANGED",
                )
                changes.add((eid, t, a, *prev, dec, why, bid, kind))
        return True

    for row in c.execute("SELECT * FROM risk_events ORDER BY id"):
        raw = dict(row)
        e, err = normalize(raw)
        if e:
            if e["event_id"] in verdicts:
                continue
            if add(e, ep["generation"], row["id"], digest(canonical(e))):
                if row["is_rollback_case"]:
                    rollback.add((e["tenant_id"], e["account_id"]))
                continue
        bad.add(
            (
                row["id"],
                row["event_id"],
                row["tenant_id"],
                err or "INVALID_EVENT",
                digest(canonical(raw)),
            )
        )
    report["rollback_accounts_checked"] = len(rollback)
    for r in c.execute("SELECT * FROM _live ORDER BY seq"):
        check(
            r["event_id"] not in verdicts
            and add(r, r["generation"], None, r["request_hash"]),
            "LIVE",
        )
    actual = list(
        c.execute("""SELECT event_id,tenant_id,account_id,bundle_id,decision,reason_code,
                 window_count,window_amount_cents,source,decided_at FROM verdicts""")
    )
    report["verdicts_count"] = len(actual)
    check(
        len(actual) == len(verdicts)
        and all(verdicts.get(r[0]) == tuple(r)[1:-1] for r in actual),
        "VERDICTS",
    )
    checks = {
        r[0]: (r[1], r[2], json.loads(r[3]))
        for r in c.execute(
            "SELECT event_id,source_id,request_hash,response FROM _bindings"
        )
    }
    check(checks.keys() == bindings.keys(), "BINDINGS")
    for row in actual:
        eid = row[0]
        if eid not in checks or eid not in bindings:
            continue
        sid, h, response = checks[eid]
        if (sid, h, response.get("cache_generation")) != bindings[eid] or any(
            response.get(k) != row[k] for k in row.keys() if k != "source"
        ):
            errors.append("RESPONSE")
            break
    obs = list(
        c.execute(
            "SELECT tenant_id,account_id,bucket_start,event_count,total_amount_cents,max_event_ts FROM monotonic_buckets"
        )
    )
    report.update(
        monotonic_bucket_event_count=sum(r[3] for r in obs),
        monotonic_bucket_amount_cents=sum(r[4] for r in obs),
    )
    check(
        len(obs) == len(buckets)
        and all(buckets.get(tuple(r[:3])) == list(r[3:]) for r in obs),
        "BUCKETS",
    )
    live = {tuple(r) for r in c.execute("SELECT * FROM _live_rejections")}
    q = list(
        c.execute(
            "SELECT source_rowid,event_id,tenant_id,reason_code,raw_payload_hash,quarantine_id FROM quarantine_events"
        )
    )
    report["quarantine_count"] = len(q)
    check(
        len(q) == len(bad) + len(live)
        and {tuple(r[:-1]) for r in q if r[0] is not None} == bad
        and {(r[5], *r[1:5]) for r in q if r[0] is None} == live,
        "QUARANTINE",
    )
    diffs = list(
        c.execute("""SELECT event_id,tenant_id,account_id,legacy_decision,legacy_reason_code,
          legacy_bundle_id,new_decision,new_reason_code,new_bundle_id,diff_type FROM replay_diffs""")
    )
    check(len(diffs) == len(changes) and set(map(tuple, diffs)) == changes, "DIFFS")


def verify(c):
    out = {
        "errors": [],
        "active_bundles_count": 0,
        "verdicts_count": 0,
        "quarantine_count": 0,
        "monotonic_bucket_event_count": 0,
        "monotonic_bucket_amount_cents": 0,
        "stale_cache_count": 0,
        "rollback_accounts_checked": 0,
    }
    try:
        check_state(c, out)
    except (
        sqlite3.Error,
        TypeError,
        ValueError,
        LookupError,
        RuntimeError,
        AttributeError,
    ):
        out["errors"].append("INVALID_STATE")
    return dict(valid=not out["errors"], **out)
