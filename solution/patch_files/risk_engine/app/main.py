"""ASGI body acquisition only; all database work runs in synchronous handlers."""

import csv
import io
import json
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from ..db import connect, exists, get_current_generation, transaction, utc_now
from ..evaluator import (
    activate,
    advance,
    audit,
    canonical,
    count_stale_cache,
    current,
    digest,
    evaluate,
    label,
    normalize,
    parse_rules,
    ready,
    recovery_ready,
    reject,
)
from ..recovery import diagnose, options, run
from ..redaction import decode_json, redact_value, sanitize_csv_cell

app = FastAPI()


async def content(request: Request):
    return await request.body()


def decode(raw):
    try:
        return decode_json(raw.decode())
    except (ValueError, RecursionError):
        return raw


def administrative(raw, optional=False):
    obj = {} if optional and not raw else decode(raw)
    if not isinstance(obj, dict):
        raise HTTPException(422, "INVALID_JSON")
    return obj


def text(obj, key, default):
    value = obj.get(key, default)
    if not label(value):
        raise HTTPException(422, "INVALID_FIELD")
    return value.strip()


@contextmanager
def database(read=False, timeout=2):
    try:
        with closing(connect(readonly=read, timeout=timeout)) as c:
            yield c
    except (sqlite3.Error, OSError, RuntimeError, ValueError) as err:
        raise HTTPException(
            503, "DATABASE_UNAVAILABLE", headers={"Retry-After": "1"}
        ) from err


@contextmanager
def online():
    with database() as c, transaction(c):
        if not recovery_ready(c):
            raise HTTPException(409, "RECOVERY_REQUIRED")
        yield c, *current(c)


@app.get("/live")
def live():
    return {"status": "alive"}


@app.get("/health")
def health():
    try:
        with closing(connect(timeout=0.15)) as c, transaction(c):
            rows = c.execute("SELECT * FROM rule_bundles WHERE is_active=1").fetchall()
            n = len(rows)
            stale = count_stale_cache(c)
            gen = get_current_generation(c)
            checks = {
                "db_connected": True,
                "bundle_single_valid": n == 1 and bool(parse_rules(rows[0])),
                "generation_valid": gen >= 1,
                "recovery_completed": ready(c),
                "stale_cache_zero": stale == 0,
            }
            try:
                current(c)
            except (RuntimeError, sqlite3.Error):
                checks["policy_current"] = False
            healthy = all(checks.values())
            status = "ok" if healthy else "degraded"
            q = (
                c.execute("SELECT count(*) FROM quarantine_events").fetchone()[0]
                if exists(c, "quarantine_events")
                else 0
            )
            if exists(c, "health_probes"):
                c.execute(
                    """INSERT INTO health_probes(status,active_bundles_count,quarantine_count,
                    stale_cache_count,checks_json,probed_at) VALUES(?,?,?,?,?,?)""",
                    (status, n, q, stale, canonical(checks), utc_now()),
                )
            else:
                status = "degraded"
                healthy = False
                checks["probe_table"] = False
            return JSONResponse(
                {
                    "status": status,
                    "db": "connected",
                    "active_bundle_id": rows[0]["bundle_id"] if n == 1 else None,
                    "active_bundles_count": n,
                    "cache_generation": gen,
                    "quarantine_count": q,
                    "stale_cache_count": stale,
                    "checks": checks,
                    "errors": [k for k, v in checks.items() if not v],
                },
                status_code=200 if healthy else 503,
            )
    except (sqlite3.Error, OSError, RuntimeError, ValueError):
        return JSONResponse(
            {
                "status": "degraded",
                "db": "unreachable",
                "errors": ["DATABASE_UNAVAILABLE"],
            },
            status_code=503,
        )


def invalid(c, body, reason):
    reject(c, body, reason)
    return JSONResponse({"reason_code": reason}, status_code=422)


@app.post("/api/v1/evaluate")
def evaluate_request(request: Request, raw: bytes = Depends(content)):
    body = decode(raw)
    event, reason = normalize(body)
    with online() as (c, bundle, gen):
        if reason:
            return invalid(c, body, reason)
        key = request.headers.get("Idempotency-Key", "").strip()
        h = digest(canonical(event))
        bound = c.execute(
            "SELECT * FROM _bindings WHERE event_id=?", (event["event_id"],)
        ).fetchone()
        header = (
            c.execute(
                "SELECT * FROM idempotency_keys WHERE idem_key=?", (key,)
            ).fetchone()
            if key
            else None
        )
        if header and header["request_hash"] != h:
            raise HTTPException(409, "KEY_CONFLICT")
        if bound and bound["request_hash"] != h:
            raise HTTPException(409, "EVENT_CONFLICT")
        if bound:
            result = json.loads(bound["response"])
        else:
            try:
                result = evaluate(c, event, bundle, parse_rules(bundle), gen)
            except OverflowError:
                return invalid(c, body, "INVALID_EVENT")
        if key and not header:
            c.execute(
                "INSERT INTO idempotency_keys VALUES(?,?,?,200,?,?)",
                (key, h, "/api/v1/evaluate", canonical(result), utc_now()),
            )
        return JSONResponse({**result, "idempotent_replay": bool(bound)})


def change(body, undo):
    actor = text(body, "actor", "ops_oncall")
    explicit = "target_bundle_id" if undo else "bundle_id"
    if not undo and explicit not in body:
        raise HTTPException(404, "MISSING_BUNDLE")
    target = text(body, explicit, None) if explicit in body else None
    with online() as (c, old, _):
        previous = old["bundle_id"]
        if not target:
            history = c.execute(
                "SELECT * FROM bundle_activations ORDER BY id DESC"
            ).fetchall()
            if (
                history
                and history[0]["bundle_id"] == previous
                and history[0]["checksum_sha256"] == old["checksum_sha256"]
            ):
                for i, row in enumerate(history[:-1]):
                    bid = row["previous_bundle_id"]
                    recorded = history[i + 1]
                    if not bid or recorded["bundle_id"] != bid:
                        break
                    if bid != previous and parse_rules(
                        c.execute(
                            "SELECT * FROM rule_bundles WHERE bundle_id=? AND checksum_sha256=?",
                            (bid, recorded["checksum_sha256"]),
                        ).fetchone()
                    ):
                        target = bid
                        break
            if not target:
                raise HTTPException(409, "NO_TARGET")
        if target == previous:
            raise HTTPException(409, "ALREADY_ACTIVE")
        row = c.execute(
            "SELECT * FROM rule_bundles WHERE bundle_id=?", (target,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "NOT_FOUND")
        if not parse_rules(row):
            raise HTTPException(422, "BAD_BUNDLE")
        return JSONResponse(
            activate(
                c, row, previous, actor, "RULE_ROLLBACK" if undo else "RULE_ACTIVATED"
            )
        )


@app.post("/api/v2/rules/activate")
def activate_rules(raw: bytes = Depends(content)):
    body = administrative(raw)
    if type(body.get("rollback", False)) is not bool:
        raise HTTPException(422, "INVALID_ROLLBACK")
    if body.get("rollback"):
        if "bundle_id" not in body:
            raise HTTPException(404, "MISSING_BUNDLE")
        return change(dict(body, target_bundle_id=body["bundle_id"]), True)
    return change(body, False)


@app.post("/api/v2/rules/rollback")
def rollback(raw: bytes = Depends(content)):
    body = administrative(raw, True)
    if set(body) - {"actor", "target_bundle_id"}:
        raise HTTPException(422, "INVALID_ROLLBACK")
    return change(body, True)


@app.post("/api/v2/appeals/{appeal_id}/resolve")
def resolve(appeal_id: str, raw: bytes = Depends(content)):
    body = administrative(raw)
    action = body.get("action")
    if action not in ("approve", "reject"):
        raise HTTPException(422, "BAD_ACTION")
    reviewer = text(body, "reviewer", "reviewer_oncall")
    with online() as (c, bundle, gen):
        sql = "SELECT * FROM false_positive_appeals WHERE appeal_id=?"
        row = c.execute(sql, (appeal_id,)).fetchone()
        if not row:
            raise HTTPException(404, "NOT_FOUND")
        if row["status"] != "pending":
            raise HTTPException(409, "TERMINAL")
        status = "approved" if action == "approve" else "rejected"
        c.execute(
            "UPDATE false_positive_appeals SET status=?,reviewer=?,resolved_at=? WHERE appeal_id=?",
            (status, reviewer, utc_now(), appeal_id),
        )
        if action == "approve":
            gen = advance(c, bundle, "APPEAL_APPROVED")
        else:
            # Rejection advances the appeal revision, not the exemption set or generation.
            c.execute(
                "UPDATE _policies SET appeals_seq=appeals_seq+1 WHERE generation=?",
                (gen,),
            )
            current(c)
        audit(
            c,
            "APPEAL_RESOLVED",
            reviewer,
            appeal_id,
            {
                "appeal_id": appeal_id,
                "tenant_id": row["tenant_id"],
                "account_id": row["account_id"],
                "action": action,
                "new_status": status,
                "reason": body.get("reason", ""),
                "contact_json": row["contact_json"],
                "cache_generation": gen,
            },
        )
        return JSONResponse(
            redact_value(
                {
                    "appeal": dict(c.execute(sql, (appeal_id,)).fetchone()),
                    "cache_generation": gen,
                }
            )
        )


@app.post("/api/v2/recovery/replay")
def trigger(raw: bytes = Depends(content)):
    body = administrative(raw, True)
    args = (
        body.get("batch_size", 200),
        body.get("resume", True),
        body.get("max_batches"),
    )
    if not options(*args):
        raise HTTPException(422, "INVALID_OPTIONS")
    with database() as c:
        try:
            return run(c, "replay", *args)["replay"]
        except BlockingIOError:
            raise HTTPException(409, "REPLAY_BUSY")


@app.get("/api/v2/incidents/diagnose")
def incidents():
    with database(True) as c, transaction(c, read=True):
        data = diagnose(c)
        data["sample_appeals"] = [
            dict(r)
            for r in c.execute(
                "SELECT * FROM false_positive_appeals ORDER BY appeal_id LIMIT 10"
            )
        ]
        data["recent_audit_events"] = (
            [
                dict(r)
                for r in c.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT 10"
                )
            ]
            if exists(c, "audit_events")
            else []
        )
        return JSONResponse(redact_value(data))


@app.get("/api/v2/exports/replay-diff")
def export(format: str = "json"):
    with database(True) as c:
        rows = redact_value(
            [dict(r) for r in c.execute("SELECT * FROM replay_diffs ORDER BY id")]
        )
    if format == "csv":
        fields = [
            "event_id",
            "tenant_id",
            "account_id",
            "legacy_decision",
            "legacy_reason_code",
            "legacy_bundle_id",
            "new_decision",
            "new_reason_code",
            "new_bundle_id",
            "diff_type",
            "created_at",
        ]
        buf = io.StringIO(newline="")
        w = csv.writer(buf)
        w.writerow(fields)
        for row in rows:
            w.writerow([sanitize_csv_cell(row[k]) for k in fields])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")
    return JSONResponse(
        {
            "total_diffs": len(rows),
            "by_type": Counter(r["diff_type"] for r in rows),
            "rows": rows,
        }
    )
