#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
HARBOR_PYTHON="${HARBOR_PYTHON:-$PYTHON_BIN}"
LOG_OUT="$ROOT_DIR/artifacts/repro_check.log"

# Check both environments before replacing any recorded evidence.
missing=0
if ! "$PYTHON_BIN" -I -B - "$ROOT_DIR/environment/requirements.lock" 2>/dev/null <<'PY'
from importlib.metadata import version
from pathlib import Path
import sys
for line in Path(sys.argv[1]).read_text().splitlines():
    if "==" in line:
        package, pin = line.split()[0].split("==")
        if version(package) != pin:
            sys.exit(1)
from fastapi.testclient import TestClient
import pytest
PY
then
  echo "[repro] PYTHON_BIN needs the pinned runtime: python -m pip install --require-hashes --only-binary=:all: -r environment/requirements.lock" >&2
  missing=1
fi
if ! "$HARBOR_PYTHON" -I -B -c 'from importlib.metadata import version; from harbor.models.task.task import Task; import sys; sys.exit(version("harbor") != "0.31.0")' 2>/dev/null; then
  echo "[repro] Set HARBOR_PYTHON to a separate interpreter with harbor==0.31.0 installed." >&2
  missing=1
fi
if ((missing)); then exit 1; fi

mkdir -p "$(dirname "$LOG_OUT")"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

{
  echo "[repro] Started at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN" "$ROOT_DIR/environment/seed_data.py" --db "$TMP_DIR/run1.db" --seed 20261227 --manifest "$TMP_DIR/m1.json" >/dev/null
  PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN" "$ROOT_DIR/environment/seed_data.py" --db "$TMP_DIR/run2.db" --seed 20261227 --manifest "$TMP_DIR/m2.json" >/dev/null

  PYTHONDONTWRITEBYTECODE=1 "$PYTHON_BIN" - "$TMP_DIR/m1.json" "$TMP_DIR/m2.json" "$ROOT_DIR" <<'PY'
import hashlib, json, sys
from pathlib import Path

m1 = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
m2 = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
root = Path(sys.argv[3])

assert m1==m2 and m1["content_sha256"]=="bc4ea32475c68feca04198d4a473ae3c7043bfebb71564c4ced6279efb3289f1"
assert m1["tables"] == m2["tables"]
print(f"[repro] Deterministic seed SHA-256 MATCH: {m1['content_sha256']}")
print(f"[repro] Seed manifest tables: {json.dumps(m1['tables'], ensure_ascii=False)}")

required = [
    "task.toml", "instruction.md", "README.md", "LICENSE", "PROVENANCE.md",
    "environment/Dockerfile", "environment/.dockerignore", "environment/requirements.lock", "environment/seed_data.py",
    "solution/solve.sh", "tests/verifier.sh", "tests/test.sh", "tests/test_outputs.py",
    "tests/mutation/mutation_runner.py", "milestones/milestones.md", "milestones/dependency_graph.mmd",
]
missing = [f for f in required if not (root / f).exists()]
assert not missing, f"Missing required Harbor files: {missing}"

df = (root / "environment" / "Dockerfile").read_text(encoding="utf-8")
assert "0000000000000000" not in df
assert "USER app" in df and "python:3.13-slim@sha256:" in df
for ln in df.splitlines():
    if ln.strip().upper().startswith("COPY "):
        assert "solution" not in ln.lower() and "tests" not in ln.lower(), f"Dockerfile leaks answer/tests: {ln}"

def manifest(base: Path) -> dict[str, str]:
    out = {}
    for p in sorted(base.rglob("*")):
        if "__pycache__" in p.parts or p.suffix == ".pyc" or not p.is_file():
            continue
        out[str(p.relative_to(base))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out

assert manifest(root / "workspace") == manifest(root / "environment" / "workspace"), "workspace/ and environment/workspace/ drifted!"
pyc_files = [str(p.relative_to(root)) for p in root.rglob("*.pyc") if ".git" not in p.parts]
assert not pyc_files, f"Stray .pyc files found: {pyc_files}"
print("[repro] Static inventory and legacy workspace sync passed.")
PY
  "$PYTHON_BIN" -I -B "$ROOT_DIR/scripts/scan_provenance.py" --out "$ROOT_DIR/artifacts/static_inventory.json"
  "$HARBOR_PYTHON" -I -B - "$ROOT_DIR" <<'PYH'
from pathlib import Path
from importlib.metadata import version
import sys
from harbor.models.task.task import Task
root=Path(sys.argv[1])
assert version("harbor")=="0.31.0" and Task.is_valid_dir(root)
task=Task(root)
assert task.config.task.name=="novaforgestudio/clawhunt-16977" and task.config.task.version
assert task.config.environment.network_mode.value=="no-network"
assert task.config.agent.user=="app" and task.config.verifier.user=="root"
selected={str(p) for p in task.file_filter.select(task.paths.tests_dir).relative_paths}
assert selected==set("app_worker.py grade.py nodeids.v1 suite.v1.json test.sh test_outputs.py verifier.sh".split()),selected
print("[repro] Harbor 0.31.0 task model + selected test payload:",sorted(selected))
PYH
  (cd "$ROOT_DIR/workspace" && "$PYTHON_BIN" -B -c 'from risk_engine.app.main import app;from fastapi.testclient import TestClient;assert TestClient(app).get("/health").status_code==200')
  echo "[repro] Legacy TestClient startup passed; no image build, pull or Harbor trial performed."
} | tee "$LOG_OUT"
