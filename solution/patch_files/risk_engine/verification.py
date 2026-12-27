"""Independent reconstruction: never rely on observed verdicts or bucket aggregates as input."""

import json
import sqlite3
from collections import Counter, defaultdict

from .evaluator import (
    COUNTERS,
    LIMIT,
    approvals,
    boundary,
    cache_coherent,
    canonical,
    count_stale_cache,
    current,
    digest,
    fingerprint,
    instant,
    normalize,
    parse_rules,
    positive,
    ready,
    valid_checkpoint,
)
from .redaction import decode_json

# Replay is checked against a fully reconstructed child below.
PARENT_FIELDS = {
    "diagnose": {
        list: "active_bundles rollback_reset_accounts",
        bool: "split_brain_detected",
        int: (
            "active_bundles_count rollback_reset_count stale_cache_count "
            "malformed_events_count quarantine_count duplicate_event_ids_count cache_generation"
        ),
    },
    "repair": {
        str: "chosen_bundle_id",
        bool: "reconciled_bundle",
        int: "stale_cache_cleared cache_generation",
    },
    "verify": {
        bool: "valid",
        list: "errors",
        int: (
            "active_bundles_count verdicts_count quarantine_count monotonic_bucket_event_count "
            "monotonic_bucket_amount_cents stale_cache_count rollback_accounts_checked"
        ),
    },
}


def parent_envelope(parent, *, exact):
    stages = {*PARENT_FIELDS, "replay"}
    if not isinstance(parent, dict) or not stages <= parent.keys():
        return False
    if exact and parent.keys() != stages:
        return False
    for stage, spec in PARENT_FIELDS.items():
        data = parent[stage]
        fields = {k: kind for kind, keys in spec.items() for k in keys.split()}
        if not isinstance(data, dict) or not fields.keys() <= data.keys():
            return False
        if exact and data.keys() != fields.keys():
            return False
        for key, kind in fields.items():
            if type(data[key]) is not kind or (kind is int and data[key] < 0):
                return False
            if kind is list and not all(type(item) is str for item in data[key]):
                return False
    return type(parent["replay"]) is dict


def check_parents(c, runs, replays, times, source_count, actual_count, check):
    for i, row in enumerate(runs):
        if row["stage"] != "all" or row["finished_at"] is None:
            continue
        status = row["status"]
        check(status in ("paused", "completed", "failed", "abandoned"), "ALL_STATUS")
        # An interruption before the first atomic batch leaves no child summary.
        if status in ("failed", "abandoned") and row["summary_json"] is None:
            continue
        parent = decode_json(row["summary_json"])
        completed_parent = status == "completed"
        if status in ("paused", "completed") and not parent_envelope(
            parent, exact=completed_parent
        ):
            check(False, "ALL_SUMMARY")
            continue
        # The writer lease serializes each parent and its replay. Do not let
        # a substituted summary select a different child with similar counters.
        child = parent["replay"]
        replay = runs[i + 1]
        rid = replay["run_id"]
        start, finish = times[row["run_id"]]
        check(
            replay["stage"] == "replay"
            and child["run_id"] == rid
            and start <= times[rid][1]
            and finish >= times[rid][0],
            "ALL_ATTRIBUTION",
        )
        if status not in ("paused", "completed"):
            continue
        expected = replays[rid]
        check(
            row["batch_size"] == replay["batch_size"]
            and child["status"] == status
            and canonical({k: child[k] for k in expected}) == canonical(expected)
            and (not completed_parent or child.keys() == expected.keys())
            and all(row[k] == child[k] for k in COUNTERS),
            "ALL_SUMMARY",
        )
        if completed_parent:
            result = parent["verify"]
            check(
                result["valid"]
                and not result["errors"]
                # The replay prefix precedes any live writes. Later live
                # verdicts may have raised the total since this parent ran.
                and source_count <= result["verdicts_count"] <= actual_count,
                "ALL_VERIFY",
            )
            check(
                c.execute(
                    "SELECT 1 FROM rule_bundles WHERE bundle_id=?",
                    (parent["repair"]["chosen_bundle_id"],),
                ).fetchone(),
                "ALL_BUNDLE",
            )


def unique_verdict_index(c):
    return any(
        [col[2] for col in c.execute("SELECT * FROM pragma_index_info(?)", (idx[1],))]
        == ["event_id"]
        for idx in c.execute("PRAGMA index_list('verdicts')")
        if idx[2] == 1 and not idx[4]
    )


def check_runs(c, ep, outcomes, source_count, actual_count, check):
    """Partition independently reconstructed source outcomes by committed cursor."""
    end = ep["boundary"]
    check(ep["committed_cursor"] == end and valid_checkpoint(c, ep), "CHECKPOINT")
    last_size = 0
    last_run = None
    times = {}
    runs = list(c.execute("SELECT * FROM recovery_runs ORDER BY rowid"))
    replays = {}
    owners = {}
    offset = 0
    completed = False
    for row in runs:
        rid, status = row["run_id"], row["status"]
        check(
            row["stage"] in ("init", "diagnose", "repair", "replay", "verify", "all"),
            "RUN_STAGE",
        )
        started = instant(row["started_at"])
        if row["finished_at"] is not None:
            finished = instant(row["finished_at"])
            check(started <= finished, "RUN_TIME")
            times[rid] = started, finished
        else:
            # The current all parent is still running during its verify stage.
            check(row["stage"] == "all" and status == "running", "RUN_TIME")
        if row["stage"] != "replay":
            continue
        size = row["batch_size"]
        check(
            bool(rid)
            and positive(size)
            and rid in times
            and status in ("completed", "paused", "failed", "abandoned"),
            "RUN",
        )
        if row["summary_json"] is None:
            # An interrupted invocation may not have committed even one batch.
            check(
                status in ("failed", "abandoned")
                and all(row[k] == 0 for k in COUNTERS),
                "RUN_EMPTY",
            )
            continue
        summary = decode_json(row["summary_json"])
        pos = summary["checkpoint_rowid"]
        start = offset
        counts = Counter()
        while offset < len(outcomes) and outcomes[offset][0] <= pos:
            _, counter, diff = outcomes[offset]
            counts[counter] += 1
            if diff is not None:
                owners[diff] = rid
                counts["diff_count"] += 1
            offset += 1
        if offset > start:
            last_size, last_run = size, rid
        check(
            all(row[k] == counts[k] for k in COUNTERS)
            and pos == (outcomes[offset - 1][0] if offset else 0)
            and (status == "completed") == (pos == end)
            and (pos == end or (offset - start) % size == 0),
            "RUN_COUNTERS",
        )
        expected = dict(
            run_id=rid,
            status="running" if status == "abandoned" else status,
            batches_run=(offset - start + size - 1) // size,
            checkpoint_rowid=outcomes[offset - 1][0] if offset else 0,
            max_event_rowid=end,
            **{k: counts[k] for k in COUNTERS},
        )
        replays[rid] = expected
        check(canonical(summary) == canonical(expected), "RUN_SUMMARY")
        completed |= status == "completed"
    check(completed and offset == len(outcomes), "RUN_TOTALS")
    check(
        last_size == ep["committed_batch_size"] and last_run == ep["committed_run"],
        "CHECKPOINT_ATTRIBUTION",
    )
    if last_run is not None:
        updated = c.execute(
            "SELECT updated_at FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'"
        ).fetchone()
        check(
            updated and times[last_run][0] <= instant(updated[0]) <= times[last_run][1],
            "CHECKPOINT_TIME",
        )
    check_parents(c, runs, replays, times, source_count, actual_count, check)
    check(
        all(
            owners.get(eid) == rid
            and times[rid][0] <= instant(created) <= times[rid][1]
            for eid, rid, created in c.execute(
                "SELECT event_id,run_id,created_at FROM replay_diffs"
            )
        ),
        "DIFF_METADATA",
    )


def check_state(c, report):
    errors = report["errors"]

    def check(ok, name):
        if not ok:
            errors.append(name)

    ep = c.execute("SELECT * FROM _epoch").fetchone()
    check(ready(c), "INCOMPLETE")
    check(
        ep and ep["boundary"] == boundary(c) and ep["digest"] == fingerprint(c),
        "SOURCE_DIGEST",
    )
    check(unique_verdict_index(c), "VERDICT_INDEX")
    check(c.execute("PRAGMA journal_mode").fetchone()[0] == "wal", "WAL")
    report["active_bundles_count"] = c.execute(
        "SELECT count(*) FROM rule_bundles WHERE is_active=1"
    ).fetchone()[0]
    active, generation = current(c)
    check(active["status"] == "active", "STATUS")
    baseline = c.execute(
        "SELECT bundle_id,version,checksum_sha256 FROM bundle_activations ORDER BY id LIMIT 1"
    ).fetchone()
    frozen = c.execute(
        "SELECT * FROM _policies WHERE generation=?", (ep["generation"],)
    ).fetchone()
    check(
        baseline
        and tuple(baseline)
        == (ep["bundle_id"], ep["bundle_version"], ep["bundle_checksum"])
        and frozen
        and frozen["bundle"] == ep["bundle_id"]
        and frozen["checksum"] == ep["bundle_checksum"]
        and digest(frozen["approved"]) == ep["appeals_digest"],
        "FROZEN_POLICY",
    )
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
    check(
        policies[generation][2] == set(map(tuple, json.loads(approvals(c)))),
        "APPROVALS",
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
    check(not report["stale_cache_count"] and cache_coherent(c, generation), "CACHE")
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
    outcomes = []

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
                outcomes.append((row["id"], "duplicate_count", None))
                continue
            before = len(changes)
            if add(e, ep["generation"], row["id"], digest(canonical(e))):
                diff = e["event_id"] if len(changes) != before else None
                outcomes.append((row["id"], "processed_count", diff))
                if row["is_rollback_case"]:
                    rollback.add((e["tenant_id"], e["account_id"]))
                continue
        outcomes.append((row["id"], "quarantined_count", None))
        bad.add(
            (
                row["id"],
                row["event_id"],
                row["tenant_id"],
                err or "INVALID_EVENT",
                digest(canonical(raw)),
            )
        )
    source_count = len(verdicts)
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
    check_runs(c, ep, outcomes, source_count, len(actual), check)
    check(
        len(actual) == len(verdicts)
        and {r[0]: tuple(r)[1:-1] for r in actual} == verdicts,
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
        and {tuple(r[:3]): list(r[3:]) for r in obs} == buckets,
        "BUCKETS",
    )
    live = {tuple(r) for r in c.execute("SELECT * FROM _live_rejections")}
    q = list(
        c.execute(
            "SELECT source_rowid,event_id,tenant_id,reason_code,raw_payload_hash,quarantine_id FROM quarantine_events"
        )
    )
    source_ids = set(
        map(
            tuple,
            c.execute("SELECT source_rowid,quarantine_id FROM _source_quarantines"),
        )
    )
    report["quarantine_count"] = len(q)
    check(
        len(q) == len(bad) + len(live)
        and len({r[5] for r in q if positive(r[5])}) == len(q)
        and {(r[0], r[5]) for r in q if r[0] is not None} == source_ids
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
        ArithmeticError,
        TypeError,
        ValueError,
        LookupError,
        RuntimeError,
        AttributeError,
        RecursionError,
    ):
        out["errors"].append("INVALID_STATE")
    return dict(valid=not out["errors"], **out)
