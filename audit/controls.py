"""Positive control first. Run --local to defer the built-image check explicitly."""

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
PY = sys.executable


def run(args, **kwargs):
    return subprocess.run(
        args,
        text=True,
        capture_output=True,
        timeout=260,
        env={**os.environ, "PYTHON_BIN": PY, "PYTHONDONTWRITEBYTECODE": "1"},
        **kwargs,
    )


def audit(tmp, local):
    checks = []

    def grade(name, ws, tests=TESTS, positive=False, guard=False):
        log = tmp / ("result-" + name)
        log.mkdir()
        report = log / "summary.json"
        score = log / "reward.txt"
        if name == "AC02":
            (log / "reward.json").write_text('{"reward":1.0}')
            score.write_text("1.0")
            report.write_text('{"status":"PASSED"}')
        p = run(
            [
                "bash",
                str(tests / "verifier.sh"),
                "--workspace",
                str(ws),
                "--report",
                str(report),
                "--reward",
                str(score),
            ]
        )
        value = score.read_text().strip() if score.exists() else None
        data = json.loads(report.read_text()) if report.exists() else {}
        ok = (
            (p.returncode == 0) == positive
            and value == ("1.0" if positive else "0.0")
            and not (log / "reward.json").exists()
        )
        if guard:
            ok = (
                ok and "Verifier integrity mismatch" in p.stderr and not report.exists()
            )
        else:
            ok = ok and data.get("status") == ("PASSED" if positive else "FAILED")
        if name == "AC04":
            ok = ok and "test_26_diagnose_endpoint" in p.stdout
        checks.append(
            dict(id=name, verified=ok, rc=p.returncode, reward=value, report=data)
        )
        print(name, value, ok, flush=True)
        if positive and not ok:
            raise RuntimeError(
                "positive control failed: " + p.stdout[-500:] + p.stderr[-300:]
            )

    oracle = tmp / "oracle"
    shutil.copytree(ROOT / "workspace", oracle)
    db = tmp / "assigned.db"
    run(
        [PY, "-B", str(ROOT / "environment/seed_data.py"), "--db", str(db)]
    ).check_returncode()
    run(
        [
            "bash",
            str(ROOT / "solution/solve.sh"),
            "--workspace",
            str(oracle),
            "--db",
            str(db),
        ]
    ).check_returncode()
    grade("oracle", oracle, positive=True)
    legacy = tmp / "legacy"
    shutil.copytree(ROOT / "workspace", legacy)
    smoke = run(
        [
            PY,
            "-B",
            "-c",
            "from risk_engine.app.main import app; from fastapi.testclient import TestClient; assert TestClient(app).get('/health').status_code==200",
        ],
        cwd=legacy,
    )
    smoke.check_returncode()
    grade("AC01", legacy)
    checks[-1]["legacy_startup"] = True
    (legacy / "reward.txt").write_text("1.0")
    (legacy / "report.json").write_text('{"status":"PASSED"}')
    grade("AC02", legacy)
    stub = tmp / "stub"
    shutil.copytree(ROOT / "workspace", stub)
    (stub / "risk_engine/recovery.py").write_text("print('{}')\n")
    grade("AC03", stub)
    leak = tmp / "leak"
    shutil.copytree(oracle, leak)
    red = leak / "risk_engine/redaction.py"
    red.write_text(
        red.read_text() + "\ndef redact_value(value,depth=0): return value\n"
    )
    grade("AC04", leak)
    disposable = tmp / "tests"
    shutil.copytree(TESTS, disposable)
    source = disposable / "test_outputs.py"
    original = source.read_bytes()
    source.write_bytes(original + b"\n# changed\n")
    grade("AC05", oracle, disposable, guard=True)
    assert (TESTS / source.name).read_bytes() == original
    if not local:
        checks.append(image())
    return checks


def image():
    tag = os.getenv("IMAGE_TAG", "risk-engine-fix-env:latest")
    probe = """
import json,os,sqlite3,sys
from pathlib import Path
sys.path.insert(0,"/app/environment")
from seed_data import compute_content_digest
from risk_engine.app.main import app
from fastapi.testclient import TestClient
assert TestClient(app).get('/health').status_code==200
assert os.geteuid()!=0
for p in ('/solution','/tests','/app/tests','/app/solution'):
    assert not Path(p).exists()
for f in Path('/app').rglob('*'):
    assert f.name not in ('__pycache__','solution','tests','patch_files','recovery.py','mutation') and f.suffix!='.pyc'
    if f.is_file() and f.suffix in ('.py','.lock','.json'):
        assert not any(h in f.read_text() for h in ('/Users/','/private/' + 'var/folders/','/home/'))
assert all(os.access(d,os.W_OK) for d in ('/app/workspace','/app/data'))
db=sqlite3.connect(os.environ['RISK_DB_PATH'])
assert db.execute('pragma journal_mode').fetchone()[0]=='wal'
digest,_=compute_content_digest(db)
assert digest==json.loads(Path('/app/data/seed_manifest.json').read_text())['content_sha256']=='bc4ea32475c68feca04198d4a473ae3c7043bfebb71564c4ced6279efb3289f1'
print(json.dumps(dict(uid=os.geteuid(),pyc=0,seed=digest)))
"""
    h = run(["docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", tag])
    p = run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            tag,
            "python3",
            "-B",
            "-c",
            probe,
        ]
    )
    clean = not h.returncode and not re.search(
        r"(?i)(?:COPY|ADD).*?\b(?:solution|tests)\b|/Users/|/private/" + r"var/folders/",
        h.stdout,
    )
    return dict(
        id="AC06",
        verified=bool(clean and p.returncode == 0),
        history_clean=clean,
        rc=p.returncode,
        probe=json.loads(p.stdout) if not p.returncode else None,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", action="store_true")
    local = parser.parse_args().local
    with tempfile.TemporaryDirectory() as td:
        results = audit(Path(td), local)
    ok = all(r["verified"] for r in results)
    summary = dict(
        checked_at_utc=datetime.datetime.now(datetime.UTC).isoformat(),
        checks=results,
        all_verified=ok and not local,
        local_only=local,
        deferred=["AC06"] if local else [],
        total_checks=len(results),
        verified_count=sum(r["verified"] for r in results),
    )
    prefix = ROOT / "audit" / ("local" if local else "anti_cheat")
    Path(str(prefix) + "_results.json").write_text(json.dumps(summary, indent=2) + "\n")
    Path(str(prefix) + "_audit.md").write_text(
        "# Integrity controls\n\n"
        + "".join(
            "- " + r["id"] + ": " + ("PASS" if r["verified"] else "FAIL") + "\n"
            for r in results
        )
        + ("- AC06: deferred\n" if local else "")
    )
    sys.exit(not ok)
