"""Semantic mutation analysis against the same trusted pytest driver as grading."""

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent
ORACLE = TESTS.parent / "solution" / "patch_files"
NODES = (TESTS / "nodeids.v1").read_text().splitlines()
E = "evaluator.py"
A = "app/main.py"
R = "recovery.py"
S = "redaction.py"
MUTANTS = [
    (
        E,
        "max_event_ts=max(max_event_ts,excluded.max_event_ts)",
        "max_event_ts=excluded.max_event_ts",
        7,
        "Decrease maximum on late arrival",
    ),
    (
        E,
        "bucket_start BETWEEN ? AND ?",
        "bucket_start = ? AND ? IS NOT NULL",
        7,
        "Use only the lower boundary bucket instead of the six-bucket window",
    ),
    (
        E,
        "type(amount) is not int",
        "not isinstance(amount,(float,int))",
        9,
        "Accept floats and booleans as cents",
    ),
    (
        E,
        "elif country in rules",
        "elif False and country in rules",
        10,
        "Ignore blocked countries",
    ),
    (
        E,
        "if digest(raw) !=",
        "if False and digest(raw) !=",
        12,
        "Ignore checksum mismatch",
    ),
    (
        E,
        "SET is_active=0,status='retired' WHERE is_active=1",
        "SET is_active=0,status='retired' WHERE is_active=1 AND (SELECT count(*) FROM rule_bundles WHERE is_active=1)>1",
        14,
        "Fail to demote the sole active bundle",
    ),
    (
        E,
        "AND generation=? AND expires_at>=?",
        "AND generation<=? AND expires_at>=?",
        17,
        "Treat outdated generation as fresh (retain four bindings)",
    ),
    (E, "and not cleared", "and True", 16, "Ignore approved exemption"),
    (
        E,
        'total >= rules["amount_threshold_cents"]',
        'total > rules["amount_threshold_cents"]',
        6,
        "Miss equality at amount threshold",
    ),
    (
        E,
        'count >= rules["count_threshold"]',
        'count > rules["count_threshold"]',
        6,
        "Miss equality at count threshold",
    ),
    (
        R,
        'stats["duplicate_count"] += 1',
        'c.execute("UPDATE monotonic_buckets SET event_count=event_count+1 WHERE tenant_id=? AND account_id=? AND bucket_start=?", (event["tenant_id"],event["account_id"],event["event_ts"]//10*10))',
        8,
        "Double count retries in buckets but keep verdict uniqueness",
    ),
    (
        R,
        "ORDER BY version DESC,bundle_id ASC",
        "ORDER BY version ASC,bundle_id ASC",
        11,
        "Select oldest active rule",
    ),
    (
        E,
        "    clear_cache(c, gen)",
        "    if reason!='BASELINE': clear_cache(c, gen)",
        11,
        "Do not clear approved blocks at repair",
    ),
    (
        R,
        # Revisit the last committed row but still advance: a full rewind is
        # now rejected by the no-progress guard before a result can be graded.
        "(pos, end, size),",
        "(pos - 1 if resume and not stats['batches_run'] else pos, end, size),",
        20,
        "Re-read the checkpoint row on resume",
    ),
    (R, 'reject(c, raw, reason, raw["id"])', "pass", 24, "Drop malformed source rows"),
    (S, "(?P<ID>", "(?P<ID>(?!)", 18, "Disable ID replacement"),
    (S, "(?P<PHONE>", "(?P<PHONE>(?!)", 26, "Disable phone replacement"),
    (
        S,
        "if s.startswith(_CSV_DANGER_PREFIXES):",
        "if False:",
        27,
        "Disable CSV neutralization",
    ),
    (
        A,
        'if header and header["request_hash"] != h:',
        "if False:",
        21,
        "Bypass header conflict",
    ),
    (
        A,
        'if row["status"] != "pending":',
        "if False:",
        19,
        "Allow terminal appeal resolution",
    ),
    (A, "healthy = all(checks.values())", "healthy = True", 28, "Force healthy status"),
    (
        A,
        '{"reason_code": reason}, status_code=422',
        '{"reason_code": reason}, status_code=500',
        25,
        "Return wrong malformed-event status",
    ),
    (
        "verification.py",
        'valid=not out["errors"]',
        "valid=True",
        31,
        "Claim success on corrupted state",
    ),
    (
        A,
        'if bound and bound["request_hash"] != h:',
        "if False:",
        21,
        "Bypass event conflict with a new key",
    ),
]


def execute(python, ws, path, node=None):
    args = [python, "-I", "-B", str(TESTS / "grade.py"), str(path)]
    if node:
        args.append(node)
    p = subprocess.run(
        args,
        env=dict(
            PATH=os.environ["PATH"],
            PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
            RISK_TARGET_WORKSPACE=str(ws),
        ),
        capture_output=True,
        text=True,
        timeout=55,
    )
    data = json.loads(path.read_text())
    failures = [e for e in data["events"] if e["status"] != "passed"]
    if data["exact"] and data["ok"] and p.returncode == 0:
        return "SURVIVED", []
    if (
        data["exact"]
        and p.returncode == data["rc"] == 1
        and failures
        and all(
            e["phase"] == "call"
            and e["assertion"]
            and e["status"] == "failed"
            and (not node or e["nodeid"] == node)
            for e in failures
        )
    ):
        return "KILLED", failures
    return "INVALID", failures


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def run_mutations(python):
    started = now()
    with tempfile.TemporaryDirectory() as td:
        if execute(python, ORACLE, Path(td) / "baseline.json")[0] != "SURVIVED":
            raise SystemExit("Oracle baseline failed: aborting mutation run")
    results = []
    for i, (file, old, new, num, description) in enumerate(MUTANTS, 1):
        node = NODES[num - 1]
        row = dict(
            id=f"M{i:02}",
            file=file,
            description=description,
            targeted_test=node,
            removed=old,
            added=new,
            status="INVALID",
        )
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            shutil.copytree(ORACLE, ws)
            target = ws / "risk_engine" / file
            src = target.read_text()
            try:
                if src.count(old) != 1:
                    raise ValueError("mutation target not unique")
                changed = src.replace(old, new)
                compile(changed, file, "exec")
                target.write_text(changed)
                status, failures = execute(python, ws, Path(td) / "target.json", node)
                if status == "SURVIVED":
                    row["full_suite_rerun"] = True
                    status, failures = execute(python, ws, Path(td) / "full.json")
                row.update(status=status, failures=failures)
            except (ValueError, OSError, SyntaxError, subprocess.TimeoutExpired) as exc:
                row["error"] = type(exc).__name__
        results.append(row)
        print(row["id"], row["status"], description, flush=True)
    counts = {
        k.lower(): sum(r["status"] == k for r in results)
        for k in ("KILLED", "INVALID", "SURVIVED")
    }
    return dict(
        started_at_utc=started,
        finished_at_utc=now(),
        baseline_passed=len(NODES),
        total_mutants=len(results),
        **counts,
        kill_rate=counts["killed"] / len(results),
        results=results,
    )


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--python", default=sys.executable)
    args = p.parse_args()
    print(f"Running {len(MUTANTS)} semantic mutants against {TESTS}...")
    rep = run_mutations(args.python)
    out_dir = Path(__file__).resolve().parent
    (out_dir / "mutation_report.json").write_text(
        json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    md = [
        "# Mutation Testing Summary (ClawHunt #16977)",
        "",
        f"- **Total Mutants**: `{rep['total_mutants']}`",
        f"- **Killed (Genuine Assertion Failures)**: `{rep['killed']}`",
        f"- **Survived**: `{rep['survived']}`",
        f"- **Invalid/Crash**: `{rep['invalid']}`",
        f"- **Kill Rate**: `{rep['kill_rate'] * 100:.1f}%`",
        "",
        "| ID | File | Target Test | Status | Mutation Description |",
        "|---|---|---|---|---|",
    ]
    for r in rep["results"]:
        md.append(
            f"| `{r['id']}` | `{r['file']}` | `{r.get('targeted_test', '')}` | **{r['status']}** | {r['description']} |"
        )
    (out_dir / "mutation_summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(
        f"SUMMARY: killed={rep['killed']}/{rep['total_mutants']} survived={rep['survived']} invalid={rep['invalid']} rate={rep['kill_rate'] * 100:.1f}%"
    )
    sys.exit(0 if (rep["survived"] == 0 and rep["invalid"] == 0) else 1)


if __name__ == "__main__":
    main()
