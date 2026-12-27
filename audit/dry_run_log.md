# Isolated Blind-Trial Dry Run Log (ClawHunt #16977)

Both blind trials were executed in clean isolated scratch directories containing **only** `instruction.md`, legacy `workspace/`, `seed_data.py`, and a freshly seeded `data/risk_engine_fix.db` — **never** `solution/` or `tests/`.

## Round 1 — Initial Spec (`flash`, before Codex red-team hardening)
- **Date (UTC)**: `2026-12-27T02:48Z`
- **Model / Role**: `flash` (`Blind Trial Solver #16977 R1`)
- **Result against real verifier (30-test v1 suite)**: **`26 / 30` passed** (`4 failed`, `0 errors`, `reward = 0.0`, `11.48s`)
- **Failure Root Causes (all 4 were hidden contract assumptions, zero core logic failures)**:
  1. `test_03_recovery_verify_stage_passes_on_recovered_db` & `test_30_random_entropy_seed_mini_db_generalization`: solver emitted `{"verify": {"passed": true, ...}}` instead of `{"verify": {"valid": true, ...}}` because v1 `instruction.md` did not specify the exact stdout JSON key `"valid"`.
  2. `test_25_online_malformed_json_returns_422_and_quarantines`: v1 test queried `event_id LIKE 'MAL-%'`, which was undocumented. Replaced with behavior check (quarantine count delta `+1`, `reason_code = 'INVALID_JSON'`, redacted excerpt).
  3. `test_27_export_replay_diff_json_and_csv_formula_neutralized`: v1 `instruction.md` did not specify the exact summary key `"by_type"` on `/api/v2/exports/replay-diff?format=json`.
- **Additional Spec Feedback Captured**:
  - Clarified exact rollback burst arithmetic (`B-06`: 12 accounts × 5 events; events 1–3 are `ALLOW/CLEAN`, events 4–5 are `BLOCK/VELOCITY_AMOUNT`, yielding `24` `MISSED_BLOCK` corrections out of `60` burst events).
  - Clarified `stale_cache_count` coherence across `cache_generations` bumps.
  - Documented exact CLI stdout envelopes for all stages (`init`, `diagnose`, `repair`, `replay`, `verify`, `all`).

## Codex `gpt-6.3-astra high` Red-Team Audit & Hardening (Between R1 and R2)
- Full read-only audit surfaced **6 Blockers (`B-01..B-06`), 16 High (`H-01..H-16`), 14 Medium (`M-01..M-14`), 15 Low (`L-01..L-15`)**.
- All 51 findings were fixed without weakening assertions (documented in `audit/fix_matrix.md`):
  - Fixed legacy relative imports (`from ..db`, `from ..evaluator`) while keeping F1–F5 intact (`B-01`).
  - Independent `event_id` + `Idempotency-Key` conflict protection (`B-02`).
  - Exact source-derived `verify` conservation even after live writes (`B-03`).
  - Isolated subprocess verifier with fail-closed `reward.txt` publication & trusted `suite.v1.json` manifest (`B-05`, `H-16`).
  - Expanded suite from 30 to **32 behavioral tests** (incl. independent reference model & structurally randomized fixtures, `H-14`, `H-15`).
  - Fixed mutation harness (`M07` binding arity bug + strict `AssertionError` attribution) → **`24/24` genuinely killed (`100.0%`)**.

## Round 2 — Hardened Spec (`flash`, after Codex fixes)
- **Date (UTC)**: `2026-12-27T03:29Z`
- **Model / Role**: `flash` (`Blind Trial Solver #16977 R2`)
- **Result against hardened 32-test verifier**: **`28 / 32` passed** (`4 failed`, `0 errors`, `8.68s`)
- **Root Cause of ALL 4 Failures (single wording contradiction in `instruction.md`)**:
  - `test_01`, `test_05`, `test_30`, `test_31` all failed at the single line `assert set(data) == {"repair", "diagnose", "replay", "verify"}` inside `cli(db, "all")`.
  - **Every core behavioral test passed** (`test_02–04`, `test_06–29`, `test_32` — including concurrency, epoch drift, integer overflow, PII redaction, all 6 CSV prefixes, quarantine occurrences, rollback chains, and honest `/health`).
  - The solver obeyed `instruction.md:125` literally when it said *"a single flat merge of the diagnose, repair, replay and verify envelopes"*, whereas both the reference solution and `tests/test_outputs.py:139` use **nested** top-level keys `{"diagnose": {...}, "repair": {...}, "replay": {...}, "verify": {...}}`.
- **Action Taken**: Fixed line 125 of `instruction.md` to explicitly state the exact nested object shape `{"diagnose": {...}, "repair": {...}, "replay": {...}, "verify": {...}}` (no test assertions weakened).

## Final Notes
- Underlying LLM billing tokens are not exposed by the local runtime harness and are honestly recorded as `null`.
- All blind-trial sandboxes were kept strictly outside the repository and no blind-trial artifacts were copied into `solution/` or `workspace/`.
