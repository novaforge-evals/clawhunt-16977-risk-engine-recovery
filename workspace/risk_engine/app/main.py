"""Legacy FastAPI service for real-time risk rule engine (with F1-F5 defects)."""
from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI, HTTPException, Request

from ..db import connect
from ..evaluator import evaluate_event_legacy

app = FastAPI(title="Risk Engine Legacy Service", version="0.1.0")


@app.get("/health")
def health() -> dict[str, Any]:
    # BUG F5: Hardcoded OK without probing database invariants!
    return {"status": "ok", "db": "assumed"}


@app.post("/api/v1/evaluate")
async def evaluate(request: Request) -> dict[str, Any]:
    body = await request.json()
    conn = connect()
    try:
        # BUG F5: No validation or quarantine for malformed payloads (may 500!)
        if not isinstance(body.get("payload_json"), str):
            body["payload_json"] = json.dumps(body.get("payload") or {})
        json.loads(body["payload_json"])
        return evaluate_event_legacy(conn, body)
    finally:
        conn.close()


@app.post("/api/v2/rules/activate")
async def activate_rules(request: Request) -> dict[str, Any]:
    body = await request.json()
    bundle_id = str(body.get("bundle_id") or "")
    conn = connect()
    try:
        # BUG F2: Sets is_active=1 without verifying checksum or clearing old active bundles atomically!
        row = conn.execute("SELECT bundle_id FROM rule_bundles WHERE bundle_id = ?", (bundle_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="bundle not found")
        conn.execute("UPDATE rule_bundles SET is_active = 1, status = 'active' WHERE bundle_id = ?", (bundle_id,))
        conn.commit()
        return {"activated": bundle_id, "warning": "non_atomic_legacy"}
    finally:
        conn.close()


@app.get("/api/v2/incidents/diagnose")
def diagnose() -> dict[str, Any]:
    conn = connect()
    try:
        active = [r["bundle_id"] for r in conn.execute("SELECT bundle_id FROM rule_bundles WHERE is_active = 1").fetchall()]
        # BUG F5: Leaks raw unredacted appeals!
        appeals = [dict(r) for r in conn.execute("SELECT * FROM false_positive_appeals LIMIT 5").fetchall()]
        return {"active_bundles": active, "sample_appeals": appeals}
    finally:
        conn.close()
