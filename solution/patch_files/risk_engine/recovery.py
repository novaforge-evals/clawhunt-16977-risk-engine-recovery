"""Single-writer recovery, frozen replay epoch and read-only inspection."""

import argparse
import fcntl
import json
import sqlite3
import uuid
from contextlib import closing, contextmanager

from .db import (
    connect,
    ensure_target_schema,
    exists,
    get_current_generation,
    transaction,
    utc_now,
)
from .evaluator import (
    LIMIT,
    activate,
    appeals_digest,
    approvals,
    boundary,
    canonical,
    check_epoch,
    check_source,
    clear_cache,
    committed_counts,
    count_stale_cache,
    current,
    evaluate,
    fingerprint,
    guard,
    normalize,
    parse_rules,
    positive,
    ready as ready,
    reject,
    valid_checkpoint,
)
from .redaction import redact_value


def diagnose(c):
    active = [
        r[0]
        for r in c.execute(
            "SELECT bundle_id FROM rule_bundles WHERE is_active=1 ORDER BY version,bundle_id"
        )
    ]
    resets = [
        r[0]
        for r in c.execute(
            "SELECT account_id FROM sliding_counters WHERE reset_count>0 ORDER BY account_id,tenant_id"
        )
    ]
    duplicates = c.execute(
        "SELECT count(*) FROM (SELECT event_id FROM risk_events GROUP BY event_id HAVING count(*)>1)"
    ).fetchone()[0]
    malformed = sum(
        bool(normalize(dict(r))[1]) for r in c.execute("SELECT * FROM risk_events")
    )
    return redact_value(
        {
            "active_bundles": active,
            "active_bundles_count": len(active),
            "split_brain_detected": len(active) != 1,
            "rollback_reset_accounts": resets,
            "rollback_reset_count": len(resets),
            "stale_cache_count": count_stale_cache(c),
            "malformed_events_count": malformed,
            "quarantine_count": c.execute(
                "SELECT count(*) FROM quarantine_events"
            ).fetchone()[0]
            if exists(c, "quarantine_events")
            else 0,
            "duplicate_event_ids_count": duplicates,
            "cache_generation": get_current_generation(c),
        }
    )


def cursor(c):
    row = c.execute(
        "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'"
    ).fetchone()
    return row[0] if row else 0


def repair(c):
    with transaction(c):
        epoch = c.execute("SELECT * FROM _epoch").fetchone()
        stale = count_stale_cache(c)
        baseline = not epoch
        reconcile = baseline or (
            epoch["completed"]
            and c.execute(
                "SELECT count(*) FROM rule_bundles WHERE is_active=1"
            ).fetchone()[0]
            > 1
        )
        if reconcile:
            rows = c.execute(
                "SELECT * FROM rule_bundles WHERE is_active=1 ORDER BY version DESC,bundle_id ASC"
            ).fetchall()
            target = next((row for row in rows if parse_rules(row)), None)
            if not target:
                raise RuntimeError("NO_VALID_ACTIVE")
            activate(c, target, None, "recovery_cli", "BASELINE")
            gen = get_current_generation(c)
        else:
            check_source(c, epoch)
            target, gen = current(c)
            if (
                approvals(c)
                != c.execute(
                    "SELECT approved FROM _policies WHERE generation=?", (gen,)
                ).fetchone()[0]
            ):
                raise RuntimeError("POLICY_MISMATCH")
            clear_cache(c, gen)
        if baseline:
            c.execute("""CREATE TABLE _legacy_verdicts_snapshot AS SELECT event_id,decision,reason_code,bundle_id
                FROM verdicts WHERE id IN (SELECT min(id) FROM verdicts GROUP BY event_id)""")
            c.execute(
                "CREATE UNIQUE INDEX legacy_event ON _legacy_verdicts_snapshot(event_id)"
            )
            c.execute("DELETE FROM verdicts")
            c.execute("DELETE FROM idempotency_keys")
            c.execute("CREATE UNIQUE INDEX unique_verdict ON verdicts(event_id)")
            revision = guard(c)
            c.execute(
                """INSERT INTO _epoch(singleton,boundary,digest,generation,bundle_id,
                    bundle_version,bundle_checksum,appeals_digest,source_seq,appeals_seq,completed)
                VALUES(1,?,?,?,?,?,?,?,?,?,0)""",
                (
                    boundary(c),
                    fingerprint(c),
                    gen,
                    target["bundle_id"],
                    target["version"],
                    target["checksum_sha256"],
                    appeals_digest(c),
                    revision["source_seq"],
                    revision["appeals_seq"],
                ),
            )
        return {
            "chosen_bundle_id": target["bundle_id"],
            "reconciled_bundle": bool(reconcile),
            "stale_cache_cleared": stale,
            "cache_generation": gen,
        }


def classify(old, new):
    if not old:
        return "DECISION_CHANGED"
    if old["decision"] != new["decision"]:
        return {"ALLOW": "MISSED_BLOCK", "BLOCK": "FALSE_POSITIVE_CLEARED"}.get(
            old["decision"], "DECISION_CHANGED"
        )
    if old["bundle_id"] != new["bundle_id"]:
        return "BUNDLE_ALIGNED"
    return None


def process(c, raw, bundle, rules, gen, stats):
    event, reason = normalize(raw)
    if event:
        if c.execute(
            "SELECT 1 FROM _bindings WHERE event_id=?", (event["event_id"],)
        ).fetchone():
            stats["duplicate_count"] += 1
            return
        try:
            out = evaluate(c, event, bundle, rules, gen, raw["id"])
        except OverflowError:
            reason = "INVALID_EVENT"
    if reason:
        reject(c, raw, reason, raw["id"])
        stats["quarantined_count"] += 1
        return
    stats["processed_count"] += 1
    old = c.execute(
        "SELECT decision,reason_code,bundle_id FROM _legacy_verdicts_snapshot WHERE event_id=?",
        (event["event_id"],),
    ).fetchone()
    kind = classify(old, out)
    if kind:
        c.execute(
            """INSERT INTO replay_diffs(run_id,event_id,tenant_id,account_id,legacy_decision,
            legacy_reason_code,legacy_bundle_id,new_decision,new_reason_code,new_bundle_id,diff_type,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                stats["run_id"],
                event["event_id"],
                event["tenant_id"],
                event["account_id"],
                *(tuple(old) if old else (None, None, None)),
                out["decision"],
                out["reason_code"],
                out["bundle_id"],
                kind,
                utc_now(),
            ),
        )
        stats["diff_count"] += 1


def new_run(c, stage, size):
    h = uuid.uuid4().hex
    rid = f"run-{h[0:8]}-{h[8:16]}-{h[16:24]}-{h[24:32]}"
    c.execute(
        """INSERT INTO recovery_runs(run_id,stage,status,batch_size,processed_count,quarantined_count,
        duplicate_count,diff_count,started_at) VALUES(?,?,'running',?,0,0,0,0,?)""",
        (rid, stage, size, utc_now()),
    )
    return rid


def save(c, rid, status, stats, summary):
    c.execute(
        """UPDATE recovery_runs SET status=?,processed_count=?,quarantined_count=?,duplicate_count=?,
        diff_count=?,finished_at=?,summary_json=? WHERE run_id=?""",
        (
            status,
            stats["processed_count"],
            stats["quarantined_count"],
            stats["duplicate_count"],
            stats["diff_count"],
            None if status == "running" else utc_now(),
            canonical(summary),
            rid,
        ),
    )


def check_commit(c, ep, pos, changes=None):
    """Check the expected epoch and cursor after all writes, including triggers."""
    check_epoch(c, ep, online=bool(ep and ep["completed"] == 1))
    stored = c.execute("SELECT * FROM _epoch").fetchone()
    if not stored or dict(stored) != dict(ep, **(changes or {})):
        raise RuntimeError("EPOCH_CHANGED")
    if cursor(c) != pos:
        raise RuntimeError("INVALID_CURSOR")


def replay(c, size, resume, limit, parent, out):
    rid = new_run(c, "replay", size)
    stats = {
        "run_id": rid,
        "status": "running",
        "batches_run": 0,
        "processed_count": 0,
        "quarantined_count": 0,
        "duplicate_count": 0,
        "diff_count": 0,
    }
    while stats["status"] == "running":
        with transaction(c):
            ep = c.execute("SELECT * FROM _epoch").fetchone()
            completed_epoch = bool(ep and ep["completed"] == 1)
            bundle, gen = check_epoch(c, ep, online=completed_epoch)
            rules = parse_rules(bundle)
            end = ep["boundary"]
            pos = cursor(c)
            if (
                pos != ep["committed_cursor"]
                or not 0 <= pos <= end
                or (completed_epoch and pos != end)
                or not valid_checkpoint(c, ep)
            ):
                raise RuntimeError("INVALID_CURSOR")
            if pos < end and limit != 0:
                for r in c.execute(
                    "SELECT * FROM risk_events WHERE id > ? AND id <= ? ORDER BY id LIMIT ?",
                    (pos, end, size),
                ):
                    process(c, dict(r), bundle, rules, gen, stats)
                    pos = r["id"]
                if pos <= ep["committed_cursor"]:
                    raise RuntimeError("INVALID_BOUNDARY")
                stats["batches_run"] += 1
            if pos == end and c.execute(
                "SELECT 1 FROM risk_events WHERE id > ? LIMIT 1", (end,)
            ).fetchone():
                raise RuntimeError("INVALID_BOUNDARY")
            if (
                pos != ep["committed_cursor"]
                or not c.execute(
                    "SELECT 1 FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'"
                ).fetchone()
            ):
                c.execute(
                    """INSERT INTO recovery_checkpoints VALUES('replay_cursor',?,?,?)
                    ON CONFLICT(checkpoint_key) DO UPDATE SET last_event_id_rowid=excluded.last_event_id_rowid,
                    batch_size=excluded.batch_size,updated_at=excluded.updated_at
                    WHERE last_event_id_rowid<excluded.last_event_id_rowid""",
                    (pos, size, utc_now()),
                )
            changes = {}
            if pos != ep["committed_cursor"]:
                changes.update(
                    committed_cursor=pos,
                    committed_batch_size=size,
                    committed_run=rid,
                    committed_counts=committed_counts(stats),
                    completed=int(pos == end),
                )
                c.execute(
                    """UPDATE _epoch SET committed_cursor=:committed_cursor,
                       committed_batch_size=:committed_batch_size, committed_run=:committed_run,
                       committed_counts=:committed_counts, completed=:completed""",
                    changes,
                )
            elif not completed_epoch and pos == end:  # Empty input.
                changes["completed"] = 1
                c.execute("UPDATE _epoch SET completed=1")
            if pos == end:
                stats["status"] = "completed"
            elif stats["batches_run"] == limit:
                stats["status"] = "paused"
            stats.update(checkpoint_rowid=pos, max_event_rowid=end)
            save(c, rid, stats["status"], stats, stats)
            if parent:
                save(c, parent, "running", stats, {**out, "replay": stats})
            check_commit(c, ep, pos, changes)
    return stats


@contextmanager
def writer(c):
    # OS lease releases on crash. Never hold a SQLite write lock across batches.
    path = c.execute("PRAGMA database_list").fetchone()[2]
    with open(path + ".recovery.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ensure_target_schema(c)
        c.execute(
            "UPDATE recovery_runs SET status='abandoned',finished_at=? WHERE status='running'",
            (utc_now(),),
        )
        try:
            yield
        except BaseException:
            c.execute(
                "UPDATE recovery_runs SET status='failed',summary_json=CASE WHEN stage='replay' AND summary_json IS NOT NULL THEN json_set(summary_json,'$.status','failed') ELSE summary_json END,finished_at=? WHERE status='running'",
                (utc_now(),),
            )
            raise


def options(size, resume, limit):
    return (
        positive(size)
        and type(resume) is bool
        and (limit is None or type(limit) is int and 0 <= limit <= LIMIT)
    )


def run(c, stage, size=200, resume=False, limit=None):
    from .verification import verify

    if not options(size, resume, limit):
        raise ValueError("INVALID_OPTIONS")
    if stage in ("diagnose", "verify"):
        with transaction(c, read=True):
            return {stage: diagnose(c) if stage == "diagnose" else verify(c)}
    out = {}
    with writer(c):
        if stage == "init":
            return {"init": {"initialized": True}}
        parent = new_run(c, "all", size) if stage == "all" else None
        if parent:
            with transaction(c, read=True):
                out["diagnose"] = diagnose(c)
        if stage != "replay" or not c.execute("SELECT 1 FROM _epoch").fetchone():
            result = repair(c)
            if stage != "replay":
                out["repair"] = result
        if stage == "repair":
            return out
        stats = out["replay"] = replay(c, size, resume, limit, parent, out)
        if parent:
            with transaction(c):
                ep = c.execute("SELECT * FROM _epoch").fetchone()
                if not ep or ep["committed_cursor"] != stats["checkpoint_rowid"]:
                    raise RuntimeError("INVALID_CURSOR")
                out["verify"] = verify(c)
                status = (
                    "paused"
                    if stats["status"] == "paused"
                    else "completed"
                    if out["verify"]["valid"]
                    else "failed"
                )
                save(c, parent, status, stats, out)
                pos = ep["boundary"] if status == "completed" else ep["committed_cursor"]
                check_commit(c, ep, pos)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--stage",
        required=True,
        choices=["init", "diagnose", "repair", "replay", "verify", "all"],
    )
    parser.add_argument("--db", required=True)
    parser.add_argument("--batch-size", type=int, default=200)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--max-batches", type=int)
    a = parser.parse_args()
    try:
        with closing(connect(a.db, readonly=a.stage in ("diagnose", "verify"))) as c:
            out = run(c, a.stage, a.batch_size, a.resume, a.max_batches)
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(
            json.dumps(
                {
                    "error": str(exc)
                    if isinstance(exc, RuntimeError)
                    else "RECOVERY_FAILED"
                }
            )
        )
        return 1
    print(canonical(out))
    return int("verify" in out and not out["verify"]["valid"])


if __name__ == "__main__":
    raise SystemExit(main())
