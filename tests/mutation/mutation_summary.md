# Mutation Testing Summary (ClawHunt #16977)

- **Total Mutants**: `24`
- **Killed (Genuine Assertion Failures)**: `24`
- **Survived**: `0`
- **Invalid/Crash**: `0`
- **Kill Rate**: `100.0%`

| ID | File | Target Test | Status | Mutation Description |
|---|---|---|---|---|
| `M01` | `evaluator.py` | `test_outputs.py::test_07_live_clock_rollback_does_not_reset_bucket` | **KILLED** | Decrease maximum on late arrival |
| `M02` | `evaluator.py` | `test_outputs.py::test_07_live_clock_rollback_does_not_reset_bucket` | **KILLED** | Use only the lower boundary bucket instead of the six-bucket window |
| `M03` | `evaluator.py` | `test_outputs.py::test_09_reject_float_and_bool_amount_cents` | **KILLED** | Accept floats and booleans as cents |
| `M04` | `evaluator.py` | `test_outputs.py::test_10_blocked_country_rule_enforced` | **KILLED** | Ignore blocked countries |
| `M05` | `evaluator.py` | `test_outputs.py::test_12_corrupted_bundle_rb033_rejected_without_mutation` | **KILLED** | Ignore checksum mismatch |
| `M06` | `evaluator.py` | `test_outputs.py::test_14_atomic_activate_rb036_and_rollback_to_rb035` | **KILLED** | Fail to demote the sole active bundle |
| `M07` | `evaluator.py` | `test_outputs.py::test_17_stale_generation_cache_row_never_trusted` | **KILLED** | Treat outdated generation as fresh (retain four bindings) |
| `M08` | `evaluator.py` | `test_outputs.py::test_16_approved_stale_cache_accounts_evaluate_allow` | **KILLED** | Ignore approved exemption |
| `M09` | `evaluator.py` | `test_outputs.py::test_06_rollback_burst_accounts_all_blocked` | **KILLED** | Miss equality at amount threshold |
| `M10` | `evaluator.py` | `test_outputs.py::test_06_rollback_burst_accounts_all_blocked` | **KILLED** | Miss equality at count threshold |
| `M11` | `recovery.py` | `test_outputs.py::test_08_monotonic_bucket_integer_conservation_exact` | **KILLED** | Double count retries in buckets but keep verdict uniqueness |
| `M12` | `recovery.py` | `test_outputs.py::test_11_repair_resolves_split_brain_to_single_rb035` | **KILLED** | Select oldest active rule |
| `M13` | `evaluator.py` | `test_outputs.py::test_11_repair_resolves_split_brain_to_single_rb035` | **KILLED** | Do not clear approved blocks at repair |
| `M14` | `recovery.py` | `test_outputs.py::test_20_resumable_replay_matches_full_replay` | **KILLED** | Re-read the checkpoint row on resume |
| `M15` | `recovery.py` | `test_outputs.py::test_24_malformed_events_quarantined_with_hash_and_redaction` | **KILLED** | Drop malformed source rows |
| `M16` | `redaction.py` | `test_outputs.py::test_18_resolve_pending_appeal_bumps_generation_and_clears_block` | **KILLED** | Disable ID replacement |
| `M17` | `redaction.py` | `test_outputs.py::test_26_diagnose_endpoint_recursively_redacts_pii` | **KILLED** | Disable phone replacement |
| `M18` | `redaction.py` | `test_outputs.py::test_27_export_replay_diff_json_and_csv_formula_neutralized` | **KILLED** | Disable CSV neutralization |
| `M19` | `app/main.py` | `test_outputs.py::test_21_online_idempotency_replay_and_409_conflict` | **KILLED** | Bypass header conflict |
| `M20` | `app/main.py` | `test_outputs.py::test_19_terminal_appeal_rejects_reresolve_409_and_404_missing` | **KILLED** | Allow terminal appeal resolution |
| `M21` | `app/main.py` | `test_outputs.py::test_28_health_probe_honest_ok_and_degraded` | **KILLED** | Force healthy status |
| `M22` | `app/main.py` | `test_outputs.py::test_25_online_malformed_json_returns_422_and_quarantines` | **KILLED** | Return wrong malformed-event status |
| `M23` | `verification.py` | `test_outputs.py::test_31_verify_rejects_corruption_even_with_live_events` | **KILLED** | Claim success on corrupted state |
| `M24` | `app/main.py` | `test_outputs.py::test_21_online_idempotency_replay_and_409_conflict` | **KILLED** | Bypass event conflict with a new key |
