# ClawHunt #16977 — Real-Time Risk Rule Engine Compound Production Incident Diagnosis & Recovery

Original Harbor v1 (`schema_version = "1.4"`) benchmark task authored by `NovaForgeStudio`, licensed under **Apache-2.0** (full canonical text in `LICENSE`) plus an explicit perpetual AI training, evaluation, and modification grant.

## Task Overview
- **Domain / Type / Difficulty**: `risk-anti-fraud` / `incident-diagnosis-and-recovery` / `expert`
- **Stack**: Python 3.13, FastAPI, SQLite WAL, Docker (`python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f`, hash-locked `environment/requirements.lock` with `--require-hashes --only-binary=:all:`)
- **Deterministic Synthetic Dataset (`--seed 20261227`)**:
  - Content SHA-256: `bc4ea32475c68feca04198d4a473ae3c7043bfebb71564c4ced6279efb3289f1`
  - 380 accounts across 4 tenants, 2,800 `risk_events` (60 NTP clock-rollback burst events across 12 accounts, 25 malformed payloads, 80 duplicate `event_id` retries), 36 `rule_bundles` (`RB-034` & `RB-035` split-brain active, `RB-033` corrupted, `RB-036` staged valid), 95 `false_positive_appeals` (40 approved incl. 18 stale `BLOCK` cache entries, 30 pending, 25 rejected).
- **Expected Canonical Recovery Output**: `2,695` authoritative verdicts, `37,108,913` cents conserved across `monotonic_buckets`, `25` quarantined occurrences, `848` `replay_diffs` (incl. `24` `MISSED_BLOCK` velocity corrections).

## Five Compound Incidents (F1–F5)
1. **F1 — Clock-Rollback Velocity Reset**: Fixed via monotonic 10s buckets (`monotonic_buckets`) and strict signed-64-bit integer `amount_cents`.
2. **F2 — Split-Brain Rule Hot-Update**: Fixed via checksum + schema validated atomic activation (`bundle_activations`) and reversible rollback.
3. **F3 — Stale Blacklist Cache**: Fixed via global `cache_generations`, authoritative approved-appeal precedence, and strict appeal lifecycle (`409` on terminal state).
4. **F4 — Non-Idempotent Replay & Missing Dedup**: Fixed via independent `event_id` + `Idempotency-Key` conflict protection (`200`/`409`) and epoch-bound resumable checkpoint CLI (`recovery_checkpoints`, `replay_diffs`).
5. **F5 — Malformed Payload Crash, Fake `/health`, & PII Leaks**: Fixed via occurrence-level `quarantine_events` (`422`), a `/health` readiness probe that persists `health_probes` rows when initialized and writable (including degraded `503` responses), separate `/live` liveness, structural recursive PII redaction, and CSV formula-injection neutralization (all 6 prefixes).

## Verified Quality Summary
| Gate | Verified Result | Artifact |
|---|---|---|
| **Harbor `0.31.0` `nop`** | **`reward = 0.0`**, `0` errored trials (`32 errors in 0.59s`), `uid=999, reward_writable=false, wal=true` | `artifacts/harbor_031_validation.json` |
| **Harbor `0.31.0` `oracle`** | **`reward = 1.0`**, `0` errored trials (**`32 passed in 19.70s`**) | `artifacts/harbor_031_validation.json` |
| **Standalone Docker Baseline** | **`reward = 0.0`**, `0/32` passed | `artifacts/baseline_report.json` |
| **Standalone Docker Oracle** | **`reward = 1.0`**, **`32/32` passed**, `0` failed, `0` errors | `artifacts/solution_report.json` |
| **Semantic Mutation Suite** | **`24 / 24` genuinely killed (`100.0%`)**, `0` survived, `0` invalid | `tests/mutation/mutation_report.json` |
| **Anti-Cheat & Integrity Audit** | **`7 / 7` verified** (positive control oracle + `AC01–AC06` incl. clean Docker image `uid=999, pyc=0, history_clean=true`) | `audit/anti_cheat_results.json` |
| **Milestones & DAG** | **`5 / 5 PASSED`**, 9-node 10-edge acyclic DAG (`valid=true`) | `artifacts/milestone_validation.json` |
| **Isolated Blind Trials** | Round 1: `26/30` (4 failed tests from 3 undocumented assumptions); Round 2: **`28/32`** (single flat-vs-nested `all` prose contradiction fixed in `instruction.md`) | `audit/dry_run_log.md` |
| **Reproducibility & Provenance** | `check_repro.sh` PASS; `scan_provenance.py` `75` files, **`issue_hits=0, passed=true`**, `23` pinned packages | `artifacts/repro_check.log`, `artifacts/provenance_scan.json` |

## Reproduction Commands

Run from the repository root with Python 3.13 and Docker. Keep host virtual environments outside the checkout: the provenance scan inventories the entire tree, including bytecode. Install the locked runtime and Harbor separately so that Harbor's dependencies cannot change the runtime pins.

```bash
host="$(mktemp -d)"
mkdir "$host/environment"
cp environment/requirements.lock "$host/environment/"
(
  cd "$host" || exit 1
  python3 -m venv .venv && .venv/bin/pip install --require-hashes --only-binary=:all: -r environment/requirements.lock
) || exit 1
python3 -m venv "$host/harbor"
"$host/harbor/bin/pip" install harbor==0.31.0
export PYTHON_BIN="$host/.venv/bin/python"
export HARBOR_PYTHON="$host/harbor/bin/python"
export PATH="$host/.venv/bin:$host/harbor/bin:$PATH"
bash scripts/check_repro.sh
```

For existing environments, set `PYTHON_BIN` to the absolute path of the locked interpreter (default: `python3`) and `HARBOR_PYTHON` to the Harbor interpreter (default: `PYTHON_BIN`). The check validates the seed, inventory, task model and legacy startup. It does not run Docker or Harbor trials.

```bash
docker build --no-cache -t risk-engine-fix-env:latest environment
harbor run -p . -a nop
harbor run -p . -a oracle
python3 -B tests/mutation/mutation_runner.py
bash audit/run_anticheat_checks.sh
python3 -B scripts/run_dry_run_milestones.py
python3 -B scripts/validate_milestones.py --dir milestones --out artifacts/milestone_validation.json
python3 -B scripts/scan_provenance.py --out artifacts/provenance_scan.json
```

## Repository Structure
- `task.toml`, `instruction.md`, `LICENSE`, `PROVENANCE.md`, `README.md`
- `environment/` (`Dockerfile`, `.dockerignore`, `requirements.lock`, `seed_data.py`, synced `workspace/`)
- `workspace/` (runnable legacy service with F1–F5 intact, byte-identical to `environment/workspace/`)
- `solution/` (`solve.sh`, `patch_files/risk_engine/`)
- `tests/` (`test.sh`, `verifier.sh`, `grade.py`, `suite.v1.json`, `nodeids.v1`, `app_worker.py`, `test_outputs.py`, `mutation/`)
- `milestones/` (`milestones.md`, `dependency_graph.mmd`, `checkpoints/check_m1..m5.py`, `run_metrics.jsonl`)
- `audit/` (`run_anticheat_checks.sh`, `anti_cheat_results.json`, `anti_cheat_audit.md`, `dry_run_log.md`, `fix_matrix.md`)
- `scripts/` (`check_repro.sh`, `run_dry_run_milestones.py`, `validate_milestones.py`, `scan_provenance.py`)
- `artifacts/` (verified logs & JSON reports)
