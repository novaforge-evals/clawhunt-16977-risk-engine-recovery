#!/usr/bin/env python3
"""Execute M1-M5 milestone checkpoints sequentially on an isolated seeded DB and record metrics."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORACLE_WS = ROOT / "solution" / "patch_files"
SEED_PY = ROOT / "environment" / "seed_data.py"
MILESTONES_DIR = ROOT / "milestones"


def _utc() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds")


def main() -> None:
    metrics_path = MILESTONES_DIR / "run_metrics.jsonl"
    records = []
    with tempfile.TemporaryDirectory(prefix="ms_16977_") as td:
        db = Path(td) / "risk_engine_fix.db"
        start = _utc()
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(SEED_PY),
                    "--db",
                    str(db),
                    "--seed",
                    "20261227",
                ],
                check=True,
                capture_output=True,
                timeout=20,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            metrics_path.write_text(
                json.dumps(
                    dict(
                        milestone="S0",
                        checkpoint="seed_data.py",
                        started_at_utc=start,
                        finished_at_utc=_utc(),
                        status="FAILED",
                        error=type(exc).__name__,
                    )
                )
                + "\n"
            )
            raise SystemExit(1) from exc
        for i in range(1, 6):
            cp = MILESTONES_DIR / "checkpoints" / f"check_m{i}.py"
            t0 = time.monotonic()
            started = _utc()
            try:
                proc = subprocess.run(
                    [sys.executable, "-B", str(cp), str(ORACLE_WS), str(db)],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
            except subprocess.TimeoutExpired:
                proc = subprocess.CompletedProcess([], 124, "", "checkpoint timed out")
            except OSError as exc:
                proc = subprocess.CompletedProcess([], 125, "", type(exc).__name__)
            dur = round(time.monotonic() - t0, 4)
            finished = _utc()
            status = (
                "PASSED"
                if proc.returncode == 0
                else ("TIMEOUT" if proc.returncode == 124 else "FAILED")
            )
            rec = {
                "milestone": f"M{i}",
                "checkpoint": cp.name,
                "started_at_utc": started,
                "finished_at_utc": finished,
                "duration_sec": dur,
                "wait_sec": 0.0,
                "tokens": None,  # Underlying billing tokens not exposed in local offline checkpoint run
                "exit_code": proc.returncode,
                "status": status,
            }
            records.append(rec)
            print(
                f"  [M{i}] {status} ({dur:.3f}s) {proc.stdout.strip()} {proc.stderr.strip()}"
            )
            if proc.returncode != 0:
                break

    metrics_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )
    sys.exit(
        0 if len(records) == 5 and all(r["exit_code"] == 0 for r in records) else 1
    )


if __name__ == "__main__":
    main()
