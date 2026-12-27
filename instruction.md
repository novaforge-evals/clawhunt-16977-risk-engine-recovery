# Real-Time Risk Rule Engine — Compound Production Incident Diagnosis & Recovery

You are the on-call staff engineer inheriting a production **real-time anti-fraud risk rule engine** (`risk_engine`, FastAPI + SQLite WAL) located at `/app/workspace`. The database at `$RISK_DB_PATH` (default `/app/data/risk_engine_fix.db`) is experiencing **five concurrent, interdependent production incidents**:

1. **F1 — Clock-Rollback Velocity Reset (False Negatives)**: Under NTP backward clock skew, legacy `sliding_counters` resets `window_count` / `window_amount_cents` whenever `event_ts < last_ts`. All 60 burst events across 12 accounts (`is_rollback_case = 1`) received legacy ALLOW verdicts; 24 of those were missed blocks.
2. **F2 — Split-Brain / Torn Rule Hot-Update**: `rule_bundles` currently has **two** bundles (`RB-034` and `RB-035`) marked `is_active = 1` simultaneously, and `POST /api/v2/rules/activate` flips `is_active = 1` non-atomically without verifying SHA-256 checksums or schema validity (corrupted bundle `RB-033` exists in the table; `RB-036` is staged and valid).
3. **F3 — Stale Blacklist Cache (False Positives)**: Forty appeals in `false_positive_appeals` are already `approved`, yet `cache_entries` (all stuck at `generation = 0`) still holds `BLOCK` entries for 18 of those cleared accounts, causing online evaluations to falsely block legitimate users.
4. **F4 — Non-Idempotent Replay & Missing Deduplication**: `risk_events` contains 80 duplicate `event_id` retry rows, and legacy `verdicts` contains duplicated rows from an unguarded replay job. Online evaluation and batch replay lack `Idempotency-Key` / `event_id` conflict protection and resumable checkpointing.
5. **F5 — Malformed Payload Crash, Fake Health Check & PII Exposure**: Twenty-five malformed rows (`is_malformed_case = 1`: corrupt JSON, negative `amount_cents`, missing/empty `account_id`, or `event_ts <= 0`) crash the replay script and risk 500s online. `GET /health` returns hardcoded `"ok"`. Diagnostics, exports, appeals, and audit logs do not recursively redact synthetic PII (`id_card`, `phone`, `card_no`, `email`, `api_token`).

## 1. Required Target Schema (14 Core Tables)

All 14 tables below must exist in SQLite WAL mode after recovery/initialization (`PRAGMA journal_mode = WAL;`). Preserve legacy data and never delete rows from `risk_events`, `rule_bundles`, or `false_positive_appeals`.

1. `risk_events` (legacy table preserved verbatim; 2,800 seeded rows)
2. `monotonic_buckets` — `(tenant_id TEXT NOT NULL, account_id TEXT NOT NULL, bucket_start INTEGER NOT NULL, event_count INTEGER NOT NULL, total_amount_cents INTEGER NOT NULL, max_event_ts INTEGER NOT NULL, PRIMARY KEY (tenant_id, account_id, bucket_start))`
3. `rule_bundles` (legacy table preserved; after successful repair, **exactly 1** row has `is_active = 1`)
4. `bundle_activations` — `(id INTEGER PRIMARY KEY AUTOINCREMENT, bundle_id TEXT NOT NULL, previous_bundle_id TEXT, version INTEGER NOT NULL, checksum_sha256 TEXT NOT NULL, status TEXT NOT NULL, activated_by TEXT NOT NULL, activated_at TEXT NOT NULL)`
5. `cache_generations` — `(scope TEXT PRIMARY KEY, generation INTEGER NOT NULL, updated_at TEXT NOT NULL, reason TEXT NOT NULL)` — maintain row `scope = 'global'`, monotonically increasing (`>= 1` after repair; incremented on every rule activation/rollback and every approved appeal resolution).
6. `verdicts` — deduplicated authoritative verdicts keyed by unique `event_id` (legacy rows may be rebuilt/cleaned or replaced via canonical recovered table keeping columns: `id, event_id, tenant_id, account_id, bundle_id, decision, reason_code, window_count, window_amount_cents, decided_at, source`). Keep the seeded column definitions and add a non-partial UNIQUE index on verdicts(event_id) at repair.
7. `false_positive_appeals` (legacy table preserved; 95 seeded rows)
8. `recovery_runs` — `(run_id TEXT PRIMARY KEY, stage TEXT NOT NULL, status TEXT NOT NULL, batch_size INTEGER NOT NULL, processed_count INTEGER NOT NULL, quarantined_count INTEGER NOT NULL, duplicate_count INTEGER NOT NULL, diff_count INTEGER NOT NULL, started_at TEXT NOT NULL, finished_at TEXT, summary_json TEXT)`
9. `recovery_checkpoints` — `(checkpoint_key TEXT PRIMARY KEY, last_event_id_rowid INTEGER NOT NULL, batch_size INTEGER NOT NULL, updated_at TEXT NOT NULL)` (use `checkpoint_key = 'replay_cursor'`).
10. `replay_diffs` — `(id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, event_id TEXT NOT NULL, tenant_id TEXT NOT NULL, account_id TEXT, legacy_decision TEXT, legacy_reason_code TEXT, legacy_bundle_id TEXT, new_decision TEXT NOT NULL, new_reason_code TEXT NOT NULL, new_bundle_id TEXT NOT NULL, diff_type TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(event_id))` where `diff_type` is one of `MISSED_BLOCK`, `FALSE_POSITIVE_CLEARED`, `BUNDLE_ALIGNED`, `DECISION_CHANGED`.
11. `quarantine_events` — `(quarantine_id INTEGER PRIMARY KEY, event_id TEXT NOT NULL, source_rowid INTEGER UNIQUE, tenant_id TEXT, reason_code TEXT NOT NULL, raw_payload_hash TEXT NOT NULL, raw_excerpt_redacted TEXT NOT NULL, quarantined_at TEXT NOT NULL)`.
12. `idempotency_keys` — `(idem_key TEXT PRIMARY KEY, request_hash TEXT NOT NULL, endpoint TEXT NOT NULL, status_code INTEGER NOT NULL, response_json TEXT NOT NULL, created_at TEXT NOT NULL)`.
13. `audit_events` — `(id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, actor TEXT NOT NULL, target_id TEXT NOT NULL, detail_json TEXT NOT NULL, created_at TEXT NOT NULL)` — `detail_json` must be recursively PII-redacted.
14. `health_probes` — `(id INTEGER PRIMARY KEY AUTOINCREMENT, status TEXT NOT NULL, active_bundles_count INTEGER NOT NULL, quarantine_count INTEGER NOT NULL, stale_cache_count INTEGER NOT NULL, checks_json TEXT NOT NULL, probed_at TEXT NOT NULL)`.

Legacy `cache_entries` must also be retained and kept coherent with `cache_generations` (refresh/invalidate stale entries during repair so no `approved` appeal account remains `BLOCK` at current generation).

Use the listed SQLite column names, declared types, non-null constraints, PKs and unconditional unique indexes.
Preserve risk_events (including IDs and flags), sliding_counters and all original appeal rows verbatim during recovery.
Preserve bundle IDs, versions, tenant IDs, rules, checksums and creation times; change only activation metadata.
Auxiliary tables/indexes are allowed. On the assigned production DB run **all** to completion before submitting:
the grader checks persisted data, not just code. Leave the production source and its recovered results intact;
exercise new traffic on copies. The service and CLI must also work on different DBs, tenant/account IDs, input
sizes, rule versions, thresholds, mixed retries and gapped positive source IDs. Do not rely on incident flags
for event validation, bundle names, row positions or fixed totals for decisions.

## 2. Event and rule semantics

Use signed 64-bit SQLite integers (MAX = 9223372036854775807). Event amounts must be JSON integers
in [0, 4611686018427387904], timestamps in [1, MAX]. Reject booleans, nulls, strings including numeric
strings, arrays and floats including 100.0. Use integer arithmetic throughout. Reject a new event with
INVALID_EVENT if accepting it would overflow the bucket or current window count or cents (check before
writing; no floating promotion). Cross-bucket and global verification totals use unbounded integers.

Rules must be a JSON object with exactly these keys: amount_threshold_cents and count_threshold
(integers 1..MAX), window_sec (integer 60), blocked_countries (array of ASCII [A-Z]{2} strings),
blacklist_accounts (array of nonblank account ID strings). Validate the lowercase hex SHA-256 of the
exact UTF-8 rules_json bytes against checksum_sha256 everywhere. Never activate an invalid rule.

Validate events in this order:
1. Invalid UTF-8/JSON or non-object body: INVALID_JSON. Non-string or blank event_id/tenant_id: INVALID_EVENT.
   Non-string or blank account_id: MISSING_ACCOUNT. Strip surrounding whitespace from valid identifiers.
2. Bad event_ts: INVALID_TIMESTAMP. Negative integer amount: NEGATIVE_AMOUNT; other bad amounts: INVALID_EVENT.
   country defaults to CN; trim it, require two ASCII letters and uppercase it, else INVALID_EVENT.
3. payload is a JSON object; payload_json is a string encoding a JSON object. Neither supplied means {}.
   If both are present require identical canonical objects. Invalid or contradictory values: INVALID_JSON.
   JSON must be finite and UTF-8 encodable. Canonical JSON throughout means Python json.dumps with
   sort_keys=True, separators=(",",":"), ensure_ascii=False, allow_nan=False, then UTF-8.
   Nested keys are sorted recursively; array order and scalar types matter.
4. On every malformed occurrence quarantine before continuing; no verdict, cache, idempotency or bucket effects.
   quarantine_id is a unique increasing integer per occurrence. For source rows use the original event_id,
   tenant_id and unique source_rowid=risk_events.id, even for multiple errors sharing one event_id.
   For HTTP use NULL source_rowid, a safe string event ID (generate any identifier if absent/unsafe;
   **no required prefix**), and string tenant or NULL. raw_payload_hash is lowercase SHA-256 of the canonical
   **whole** source row (all columns as a dictionary) or whole parsed HTTP body before normalization/redaction.
   For unparseable HTTP bytes hash those exact bytes. Store a redacted excerpt as specified below.

Process in ascending source id, first **valid** occurrence per normalized event_id wins, even after an invalid
occurrence. Subsequent valid retries are duplicates, not extra events. On each new valid event, regardless
of decision, upsert by (tenant_id,account_id,bucket_start), with bucket_start = event_ts // 10 * 10.
Add one and the exact cents, retaining MAX(max_event_ts,event_ts). Never reset or discard on clock skew.
Sum counts and cents **including** the new event across this tenant/account's six buckets
[bucket_start−50, bucket_start], inclusive. Exclude future buckets and bucket_start−60.

First matching condition wins:
- account_id in blacklist_accounts AND no approved appeal for this tenant/account → BLOCK/BLACKLIST.
- normalized country in blocked_countries → BLOCK/BLOCKED_COUNTRY.
- window_amount_cents >= amount_threshold_cents → BLOCK/VELOCITY_AMOUNT.
- window_count >= count_threshold → BLOCK/VELOCITY_COUNT.
- otherwise ALLOW/CLEAN.

**Default rollback incident:** Process all 12 × 5 = 60 events in ingestion order. Offsets 0,4,1,2,12 have
one adjacent backward step; reset_count=2 is seeded evidence, not a derived count. Each event adds 60,000 cents.
For each account events 1–3 are ALLOW/CLEAN and events 4–5 BLOCK/VELOCITY_AMOUNT. Exactly 24 corrections,
not 60; no CLEAN_ROLLBACK_RESET remains.

### Cache authority and diagnostics

Cache entries represent blacklist state only. An entry is a hit only when generation equals the global generation,
expires_at >= event_ts (equality is fresh), and its decision agrees with effective blacklisting. Neither a fresh
contradiction nor a stale, future-generation or expired entry overrides policy. On a hit leave the entry unchanged;
on a miss refresh any existing entry with the authoritative blacklist decision, current generation, new updated_at
and expires_at later than event_ts (saturate at MAX). Never cross tenants. No insertion is required for absent rows.

**stale_cache_count** counts cache rows, once each, for which an approved appeal exists for that same tenant
and account AND (decision='BLOCK' OR generation differs from global). Ignore TTL in this metric. Missing global
generation reads as zero for diagnosis only. Thus 18 initially, not all 88 legacy cache records. Repair and
each generation increment must set every such approved account's existing cache row to ALLOW at the new
generation, including old ALLOW rows. Retain the rows. The global generation starts at 1 on initial repair and
increments by one per successful activation, rollback or approval, never on errors, rejection or no-op replay.

## 3. Recovery CLI and exact stdout

From /app/workspace:
```bash
python3 -m risk_engine.recovery --db /app/data/risk_engine_fix.db --stage all --batch-size 200
```
Stages: init, diagnose, repair, replay, verify, all. Optional --batch-size (default 200; integer 1..MAX),
--resume, --max-batches (omitted = unlimited; integer 0..MAX). Use one JSON object on stdout; operational
logs only on stderr. Exit 0 on success including paused replay, nonzero on errors or invalid verification
(including paused all). Operational errors may use {"error":"CODE"}; invalid verify must still emit the
verify envelope. The following are exact stage envelopes with illustrative values. Counts, sums, generations,
cursor and sizes are integers, IDs are strings, errors is an array of strings, flags are JSON booleans.
```json
{"init":{"initialized":true}}
{"diagnose":{"active_bundles":["RB-034","RB-035"],"active_bundles_count":2,"split_brain_detected":true,"rollback_reset_accounts":["ACC-0001","ACC-0002","ACC-0003","ACC-0004","ACC-0005","ACC-0006","ACC-0007","ACC-0008","ACC-0009","ACC-0010","ACC-0011","ACC-0012"],"rollback_reset_count":12,"stale_cache_count":18,"malformed_events_count":25,"quarantine_count":0,"duplicate_event_ids_count":80,"cache_generation":0}}
{"repair":{"chosen_bundle_id":"RB-035","reconciled_bundle":true,"stale_cache_cleared":18,"cache_generation":1}}
{"replay":{"run_id":"example","status":"completed","batches_run":14,"processed_count":2695,"quarantined_count":25,"duplicate_count":80,"diff_count":848,"checkpoint_rowid":2800,"max_event_rowid":2800}}
{"verify":{"valid":true,"errors":[],"active_bundles_count":1,"verdicts_count":2695,"quarantine_count":25,"monotonic_bucket_event_count":2695,"monotonic_bucket_amount_cents":37108913,"stale_cache_count":0,"rollback_accounts_checked":12}}
```
**all** returns one JSON object containing the four top-level keys `"diagnose"`, `"repair"`, `"replay"`, and `"verify"` (in that workflow order, with no `"init"` or `"all"` wrapper), each mapping to its respective inner stage object shown above (e.g., `{"diagnose": {...}, "repair": {...}, "replay": {...}, "verify": {...}}`). Include the **valid** key inside `"verify"` even when false, with nonempty errors on failure.
- init initializes schema and WAL only. diagnose and verify are strictly read-only, including schema and
  journal mode, even on legacy data. Diagnose lists active IDs in ascending version then ID order (split flag
  iff count != 1); list account IDs per counter row with reset_count > 0, sorted by account then tenant.
  rollback_reset_count counts those rows, not resets. duplicate_event_ids_count counts raw event ID groups
  of size >1, not excess rows. malformed_events_count counts field-validation failures before deduplication;
  quarantine_count counts actual recorded occurrences. Absent infrastructure contributes zero to diagnosis.
- repair initializes if needed. In one BEGIN IMMEDIATE choose the highest version valid **active** row
  (ties: lexicographically smallest bundle ID); fail without promoting staged/inactive rules if none.
  Mark chosen active, other actives retired with is_active=0, and persist one baseline activation with
  previous_bundle_id NULL, checksum, version, actor, timestamp and audit row. Never record an invalid or
  self predecessor. Report reconciled_bundle true when establishing the baseline, stale_cache_cleared equal to
  pre-repair stale_cache_count. Snapshot earliest legacy verdict (lowest verdicts.id per event_id) with
  indexed lookups before rebuilding verdicts. Remove legacy idempotency mappings. Freeze the source input
  boundary/content, rule identity/checksum, generation and approved exemptions as one replay epoch.
- replay initializes and repairs fresh legacy input if necessary. Allow only one recovery writer per DB.
  Refuse a competing HTTP replay with 409 or serialize it from the newly committed cursor. Block online
  evaluation, rule changes and appeal changes with 409 before replay completion. Never serve legacy verdicts.
  Reject epoch drift (including in-place source edits while paused) without advancing the checkpoint; never mix epochs. Read at most batch_size **source rows** in each transaction.
  Resume strictly after replay_cursor even without --resume (never rewind). A limit of zero commits no
  events and reports/persists cursor 0 on new input. Status paused if rows remain, completed otherwise. A 250-row batch after cursor 500 on default
  data must reach 750 with 250 new verdicts and zero duplicates. Completed replay reruns report zero new
  processed, duplicate, quarantine and diff counts; preserve original rows, timestamps, cursor and generations.
- Use unique replay run IDs. Commit per-invocation counters, checkpoint last processed source id and batch size,
  verdicts, bindings, diffs and quarantines atomically per batch. Counters count new verdicts, quarantined
  occurrences, valid source retries and inserted differences respectively. Keep finished_at and summary_json
  (exact replay object) on paused/completed runs. A failed batch rolls back completely, records failed status
  and retains prior committed counters/cursor; mark interrupted running runs abandoned on next writer entry.
  Record a separate stage=all parent run with child results and final verification in summary_json (exact all
  output on success), completed only if valid; distinguish paused and failed. Repeating all must not change
  authoritative rows, activation history, cache, generation, checkpoint timestamps or diffs.
- replay_diffs: for each first valid source event compare against its earliest legacy verdict. If absent,
  use NULL legacy columns and DECISION_CHANGED. ALLOW→BLOCK is MISSED_BLOCK, BLOCK→ALLOW is
  FALSE_POSITIVE_CLEARED, other decision changes are DECISION_CHANGED. Only if decisions match and
  bundles differ use BUNDLE_ALIGNED. Ignore reason-only differences. Store all original/new decision, reason
  and bundle fields plus event's tenant/account, event ID, run ID and creation time, exactly once. No live
  diffs. Default totals: 24 missed, 126 cleared, 698 aligned.
- verify must independently reconstruct exact expected event IDs and verdict attributes (including tenant,
  account, bundle, decision, reason, counts and cents), exact per-tenant/account/bucket counts, amounts and
  maximum timestamps, exact quarantine identities, reasons, source IDs and hashes, and all replay diffs.
  Check WAL, unique verdicts, single valid active bundle, exact current global generation >=1, approved
  cache coherence and persisted replay completion/cursor. Count distinct rollback tenant/account pairs.
  Preserve enough ordered live inputs and policy history to verify all later online events under their actual
  policy generation, including after approvals and rule changes. Never skip source or bucket checks because
  live rows exist. Substitutions, omissions, extras, misattribution and conserved-total redistributions fail.

## 4. HTTP API — risk_engine.app.main:app

Resolve RISK_DB_PATH on every request, including changes within one client. Use synchronous handlers or
offload SQLite work; don't block the event loop. Mutations use BEGIN IMMEDIATE and bounded lock waits,
rollback only open transactions. Database faults including late audit insertion failures return 503 without
partial mutation. Under a held writer, return retryable 503 on lock timeout, and answer liveness and health
within one second (health may return 503). Unless explicitly optional, require JSON objects. Invalid JSON,
arrays, null, invalid option types or blank actor/reviewer return 422, with no administrative effects. Distinguish
an absent optional body from malformed bytes. Never return 500 on bad requests.

- GET /live → 200 {"status":"alive"} independent of DB. GET /health is readiness: use one coherent snapshot
  without creating a file, tables or generation. Require connectivity, infrastructure, exactly one valid
  active bundle, positive global generation, completed recovery and zero stale_cache_count. On success
  return 200 with status="ok", db="connected", active_bundle_id, active_bundles_count, cache_generation,
  quarantine_count, stale_cache_count, checks (named booleans) and errors (empty array). Otherwise return
  503 status="degraded" with nonempty structured error codes and observed counts if available. For missing
  or unreachable DB: db="unreachable", errors=["DATABASE_UNAVAILABLE"]. Never leak paths or stack traces.
  When writable and initialized, append a health_probes row with matching status, counts, checks_json
  (the checks object) and timestamp, including degraded probes. No write is expected on unavailable DBs.
- POST /api/v1/evaluate: submit the event fields from §2. On 200 return exactly event_id, tenant_id,
  account_id, bundle_id, decision, reason_code, window_count, window_amount_cents, decided_at (timestamp
  string), cache_generation and idempotent_replay (boolean). Invalid events → 422 and quarantine.
  Bind the SHA-256 of canonical {event_id,tenant_id,account_id,event_ts,amount_cents,country,payload}
  after normalization to **both** event_id and optional trimmed nonblank Idempotency-Key in distinct namespaces.
  Ignore unrelated metadata. Bind the first valid replayed request too. Inside one transaction check both:
  any mismatching binding → 409 and no writes, even with a new header or no header. A match returns the
  original result including generation and decided_at, changing only idempotent_replay from false to true;
  bind a new matching header. Concurrent matching calls produce exactly one initial result, conflicts one
  winner, and distinct events in a common bucket must not lose increments.
- POST /api/v2/rules/activate accepts {"bundle_id":"RB-036","actor":"ops","rollback":false}.
  actor and boolean rollback are optional. Missing/unknown ID → 404; blank ID, invalid checksum or schema
  → 422. Same target as current → 409. rollback=true selects explicit rollback to bundle_id.
  POST /api/v2/rules/rollback accepts an absent body or an object with optional actor and target_bundle_id only (unknown fields → 422).
  Without an explicit target follow the current activation's connected predecessor chain to the nearest
  distinct valid checksummed historical rule, skipping invalid entries, stopping at a baseline. No reversible
  target → 409. Rollbacks themselves are reversible. On either success demote the prior rule to retired,
  activate the target, append activation history and audit with target_id=bundle ID, refresh generation
  and return 200 with exactly activated_bundle_id, previous_bundle_id, version (integer), cache_generation,
  active_bundles_count=1. Failures preserve all state.
- POST /api/v2/appeals/{appeal_id}/resolve accepts action="approve" or "reject", optional nonblank
  reviewer and optional reason (including structured JSON). Invalid action → 422 before lookup, unknown →
  404, non-pending → 409. Atomically update status to approved/rejected, reviewer and resolved_at, refresh
  generation and cache on approval only, append an audit with target_id=appeal ID and supplied reason
  in detail_json.reason. Return 200 {"appeal":{...updated row...},"cache_generation":1} with actual generation.
- POST /api/v2/recovery/replay accepts an omitted body or {"batch_size":200,"resume":true,"max_batches":null}
  (defaults shown). Apply CLI bounds and strict JSON types. Return 200 with the exact inner replay object.
- GET /api/v2/incidents/diagnose is read-only. Return the inner diagnose object plus sample_appeals
  (first 10 full rows ordered by appeal_id), recent_audit_events (latest 10 full rows in descending id order,
  empty before initialization). Do not omit available records.
- GET /api/v2/exports/replay-diff?format=json (default): return exactly
  {"total_diffs":848,"by_type":{"MISSED_BLOCK":24,"FALSE_POSITIVE_CLEARED":126,"BUNDLE_ALIGNED":698},"rows":[...]}.
  Use live counts grouped by redacted diff_type (only observed groups) and **every** persisted row including
  id and run_id, ascending id. format=csv returns the same ordered rows with this exact header:
  event_id,tenant_id,account_id,legacy_decision,legacy_reason_code,legacy_bundle_id,new_decision,new_reason_code,new_bundle_id,diff_type,created_at
  Use standard CSV quoting, NULL as empty, preserve commas, quotes and embedded newlines. After redaction,
  prepend one apostrophe iff the very first character is =, +, -, @, TAB or CR. Apply to every column.
  Leading spaces, LF and already-quoted values are not additional triggers.

## 5. Structural PII redaction

Before serialization redact diagnostic, appeal and export responses, stored audit actor, target_id,
detail_json, activation activated_by and quarantine excerpts. Traverse objects (including PII in keys),
lists, nested JSON-encoded strings (retain their string encoding), strings and numeric identifiers.
Preserve ordinary context. Replace the **whole** value of sensitive keys (case insensitive), even numbers,
objects and arrays. Use these exact placeholders:
- id_card, ssn and standalone 18-digit IDs or 17 digits ending X/x → [REDACTED_ID].
- card_no, bank_card and other 13–19 digit runs → [REDACTED_CARD].
- phone, mobile and 11-digit Chinese mobiles starting 13–19 → [REDACTED_PHONE].
- email and addresses matching [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,} → [REDACTED_EMAIL].
- api_token, token, password, secret and tokens beginning rk_ or sk- followed by at least eight
  letters/digits/underscores/hyphens → [REDACTED_TOKEN].

Consume whole email/token matches before embedded digit runs; prioritize IDs over cards over phones.
Never leave partial identifiers. Store the first 500 characters of the structurally redacted canonical
JSON as raw_excerpt_redacted; use exactly [REDACTED] for unparseable HTTP bytes or malformed payload_json
values rather than copying untrusted fragments. Do not expose opaque passwords or container contents.
