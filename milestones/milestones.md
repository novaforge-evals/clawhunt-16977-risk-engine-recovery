# Milestones Breakdown (ClawHunt #16977 — Risk Engine Compound Incident Recovery)

| Milestone | Scope | Verification Checkpoint | Dependencies |
|---|---|---|---|
| **M1** | Incident Diagnosis & Schema Initialization (detect F1–F5, create 14 target tables in WAL mode) | `checkpoints/check_m1.py` | Seeded DB (`S0`) |
| **M2** | Split-Brain Rule Reconciliation & Cache Generation Repair (single active `RB-035`, clear 18 stale `BLOCK` rows) | `checkpoints/check_m2.py` | `M1` |
| **M3** | Idempotent Resumable Replay & Monotonic Buckets (2,695 valid unique events, 80 dupes skipped, 25 quarantined, 12 rollback accounts blocked) | `checkpoints/check_m3.py` | `M1`, `M2` |
| **M4** | Online API Hardening & Security Controls (idempotency 200/409, bundle activate/rollback, appeal resolve, recursive PII redaction, CSV neutralization, honest `/health`) | `checkpoints/check_m4.py` | `M2`, `M3` |
| **M5** | Full Invariant Conservation & Random-Seed Generalization (`verify` clean, 0 stale cache, exact integer bucket sums, fresh random-seed mini-DB verified) | `checkpoints/check_m5.py` | `M3`, `M4` |
