"""Trusted black-box checks. No application code runs in this interpreter."""

from concurrent.futures import ThreadPoolExecutor
import csv, hashlib, importlib.util, io, json, os, random, re, shutil, sqlite3, subprocess, sys, tempfile
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HARBOR = HERE == Path("/tests")
WS = Path(
    os.environ.get(
        "RISK_TARGET_WORKSPACE", "/app/workspace" if HARBOR else ROOT / "workspace"
    )
).resolve()
PRODUCTION = Path("/app/data/risk_engine_fix.db")
SEED_SCRIPT = (
    Path("/app/environment/seed_data.py")
    if HARBOR
    else ROOT / "environment" / "seed_data.py"
)
WORKER = (HERE / "app_worker.py").read_text()
CHILD = {"user": "app", "group": "app", "extra_groups": []} if HARBOR else {}
E = "/api/v1/evaluate"
A = "/api/v2/rules/activate"
R = "/api/v2/rules/rollback"
P = "/api/v2/recovery/replay"
D = "/api/v2/incidents/diagnose"
X = "/api/v2/exports/replay-diff"
B = "/api/v2/appeals/APL-041/resolve"
MAX = 2**63 - 1
RAW_ID_RE = re.compile(r"(?<!\d)\d{17}[\dXx](?![\dA-Za-z])")
RAW_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
RAW_CARD_RE = re.compile(r"(?<!\d)\d{13,19}(?!\d)")
RAW_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
RAW_TOKEN_RE = re.compile(r"\b(?:rk|sk)[_-][A-Za-z0-9_-]{8,}\b")


def _load_seed_mod():
    spec = importlib.util.spec_from_file_location("seed_data_mod", str(SEED_SCRIPT))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _assert_no_raw_pii(text: str, ctx: str) -> None:
    assert not RAW_ID_RE.search(text), (
        f"Raw ID card leaked in {ctx}: {RAW_ID_RE.search(text).group(0)}"
    )
    assert not RAW_CARD_RE.search(text), (
        f"Raw bank card leaked in {ctx}: {RAW_CARD_RE.search(text).group(0)}"
    )
    assert not RAW_PHONE_RE.search(text), (
        f"Raw phone leaked in {ctx}: {RAW_PHONE_RE.search(text).group(0)}"
    )
    assert not RAW_EMAIL_RE.search(text), (
        f"Raw email leaked in {ctx}: {RAW_EMAIL_RE.search(text).group(0)}"
    )
    assert not RAW_TOKEN_RE.search(text), (
        f"Raw token leaked in {ctx}: {RAW_TOKEN_RE.search(text).group(0)}"
    )


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def connect(db):
    c = sqlite3.connect(db, isolation_level=None)
    c.row_factory = sqlite3.Row
    return c


def rows(c, sql, args=()):
    return list(map(tuple, c.execute(sql, args)))


def scalar(c, sql):
    return c.execute(sql).fetchone()[0]


def table(c, name):
    return rows(c, f"SELECT * FROM {name} ORDER BY rowid")


def gen(c):
    return scalar(c, "SELECT generation FROM cache_generations WHERE scope='global'")


def snapshot(c, names):
    return [table(c, n) for n in names.split()]


def share(path):
    if HARBOR:
        shutil.chown(path, "app", "app")


def env(db):
    return {"PATH": os.environ["PATH"], "RISK_DB_PATH": str(db), "HOME": str(db.parent)}


ENVELOPES = {
    "init": {bool: "initialized"},
    "diagnose": {
        list: "active_bundles rollback_reset_accounts",
        bool: "split_brain_detected",
        int: "active_bundles_count rollback_reset_count stale_cache_count malformed_events_count quarantine_count duplicate_event_ids_count cache_generation",
    },
    "repair": {
        str: "chosen_bundle_id",
        bool: "reconciled_bundle",
        int: "stale_cache_cleared cache_generation",
    },
    "replay": {
        str: "run_id status",
        int: "batches_run processed_count quarantined_count duplicate_count diff_count checkpoint_rowid max_event_rowid",
    },
    "verify": {
        bool: "valid",
        list: "errors",
        int: "active_bundles_count verdicts_count quarantine_count monotonic_bucket_event_count monotonic_bucket_amount_cents stale_cache_count rollback_accounts_checked",
    },
}


def envelope(stage, obj):
    fields = {k: t for t, keys in ENVELOPES[stage].items() for k in keys.split()}
    assert type(obj) is dict and obj.keys() == fields.keys(), stage
    for key, kind in fields.items():
        assert type(obj[key]) is kind, (stage, key, obj[key])
        if kind is list:
            assert all(type(x) is str for x in obj[key])
    if stage == "verify":
        assert obj["valid"] == (not obj["errors"])


def cli(db, stage, *args, fail=False, ws=WS, probe="", trace=None):
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            probe
            + 'import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("risk_engine.recovery",run_name="__main__")',
            str(ws),
            "--db",
            str(db),
            "--stage",
            stage,
            *map(str, args),
        ],
        cwd=ws,
        env=env(db),
        **CHILD,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if "Traceback (most recent call last)" in proc.stderr or not proc.stdout.strip():
        raise RuntimeError(proc.stderr[-500:] or "no CLI response")
    if trace is not None:
        trace.extend(
            line[4:] for line in proc.stderr.splitlines() if line.startswith("SQL:")
        )
    data = json.loads(proc.stdout)
    if not fail and "error" in data:
        raise RuntimeError(data["error"])
    assert (proc.returncode != 0) == fail, (proc.returncode, data)
    if stage == "all":
        assert set(data) == {"repair", "diagnose", "replay", "verify"}
        for name, obj in data.items():
            envelope(name, obj)
        assert data["verify"]["valid"] is not fail
        return data
    if not fail or stage == "verify":
        assert set(data) == {stage}
        envelope(stage, data[stage])
    return data.get(stage, data)


class Driver:
    def __init__(self, ws=WS):
        self.p = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", WORKER, str(ws)],
            env={"PATH": os.environ["PATH"]},
            cwd=ws,
            **CHILD,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def batch(self, db, requests):
        print(json.dumps([str(db), requests]), file=self.p.stdin, flush=True)
        data = json.loads(self.p.stdout.readline())
        if not isinstance(data, list):
            raise RuntimeError(data)
        assert len(data) == len(requests)
        return data

    def call(self, db, url, body=None, code=200, *, key=None, raw=None):
        opts = {"headers": {"Idempotency-Key": key} if key else {}}
        if raw is not None:
            opts["content"] = raw
        elif body is not None:
            opts["json"] = body
        method = "GET" if url.startswith((X, D, "/health", "/live")) else "POST"
        status, s, _ = self.batch(db, [(method, url, opts)])[0]
        if status == 503 and code != 503:
            raise RuntimeError(s[:200])
        assert status == code, (url, status, s[:300])
        return s if "format=csv" in url else json.loads(s)

    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.p.stdout.close()


@pytest.fixture(scope="session")
def api():
    worker = Driver()
    yield worker
    worker.close()


@pytest.fixture(scope="session", autouse=True)
def base():
    # Keep the template and reference input private even when grading as root.
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "seed.db"
        manifest = _load_seed_mod().generate_seed(p, 20261227)
        assert manifest["tables"] == dict(
            sliding_counters=380,
            risk_events=2800,
            rule_bundles=36,
            verdicts=2775,
            false_positive_appeals=95,
            cache_entries=88,
        )
        if HARBOR or PRODUCTION.exists():
            assert PRODUCTION.is_file() and not PRODUCTION.is_symlink()
            with closing(connect(p)) as source, closing(connect(PRODUCTION)) as prod:
                schema(prod)
                compare(prod, model(source))
                assert protected(prod) == protected(source)
                assert (
                    scalar(
                        prod,
                        "SELECT count(*) FROM recovery_runs WHERE stage='all' AND status='completed'",
                    )
                    >= 1
                )
                assert cli(PRODUCTION, "verify")["valid"] is True
        yield p


@pytest.fixture
def folder():
    with tempfile.TemporaryDirectory(dir="/tmp" if HARBOR else None) as td:
        share(td)
        yield Path(td)


def copy(src, to):
    shutil.copyfile(src, to)
    share(to)
    return to


@pytest.fixture
def fresh(base, folder):
    return copy(base, folder / "fresh.db")


@pytest.fixture(scope="session")
def template(base):
    with tempfile.TemporaryDirectory(dir="/tmp" if HARBOR else None) as td:
        share(td)
        db = copy(base, Path(td) / "recovered.db")
        cli(db, "replay")
        private = base.parent / "template.db"
        with closing(connect(db)) as c, closing(connect(private)) as dest:
            c.backup(dest)
        yield private


@pytest.fixture
def db(template, folder):
    return copy(template, folder / "online.db")


@pytest.fixture
def c(db):
    with closing(connect(db)) as con:
        yield con


@pytest.fixture
def call(api, db):
    return lambda *args, **kwargs: api.call(db, *args, **kwargs)


def event(eid="live", amount=1, ts=1770000000, account="free", tenant="east", **kwargs):
    return dict(
        event_id=eid,
        tenant_id=tenant,
        account_id=account,
        event_ts=ts,
        amount_cents=amount,
        **kwargs,
    )


def protected(c):
    return snapshot(c, "risk_events sliding_counters false_positive_appeals") + [
        rows(
            c,
            "SELECT bundle_id,version,tenant_id,rules_json,checksum_sha256,created_at FROM rule_bundles ORDER BY 1",
        )
    ]


# Column suffixes: # INTEGER, * primary key, ? nullable.
SPEC = {
    "risk_events": "id#* event_id tenant_id account_id? event_ts#? amount_cents#? country payload_json ingested_at is_rollback_case# is_malformed_case#",
    "sliding_counters": "tenant_id* account_id* last_ts# window_count# window_amount_cents# reset_count#",
    "cache_entries": "tenant_id* account_id* decision reason_code generation# expires_at# updated_at",
    "rule_bundles": "bundle_id* version# tenant_id status is_active# rules_json checksum_sha256 created_at activated_at?",
    "false_positive_appeals": "appeal_id* tenant_id account_id status reason contact_json reviewer? created_at resolved_at?",
    "monotonic_buckets": "tenant_id* account_id* bucket_start#* event_count# total_amount_cents# max_event_ts#",
    "bundle_activations": "id#* bundle_id previous_bundle_id? version# checksum_sha256 status activated_by activated_at",
    "cache_generations": "scope* generation# updated_at reason",
    "recovery_runs": "run_id* stage status batch_size# processed_count# quarantined_count# duplicate_count# diff_count# started_at finished_at? summary_json?",
    "recovery_checkpoints": "checkpoint_key* last_event_id_rowid# batch_size# updated_at",
    "replay_diffs": "id#* run_id event_id tenant_id account_id? legacy_decision? legacy_reason_code? legacy_bundle_id? new_decision new_reason_code new_bundle_id diff_type created_at",
    "quarantine_events": "quarantine_id#* event_id source_rowid#? tenant_id? reason_code raw_payload_hash raw_excerpt_redacted quarantined_at",
    "idempotency_keys": "idem_key* request_hash endpoint status_code# response_json created_at",
    "audit_events": "id#* event_type actor target_id detail_json created_at",
    "health_probes": "id#* status active_bundles_count# quarantine_count# stale_cache_count# checks_json probed_at",
    "verdicts": "id#* event_id tenant_id account_id? bundle_id decision reason_code window_count# window_amount_cents# decided_at source",
}


def schema(c, initialized=False):
    assert scalar(c, "PRAGMA journal_mode") == "wal"
    for table_name, cols in SPEC.items():
        info = {r[1]: r for r in c.execute(f"pragma table_info({table_name})")}
        pk = []
        for col in cols.split():
            name = col.rstrip("*#?")
            assert name in info, (table_name, name)
            r = info[name]
            assert r[2].upper() == ("INTEGER" if "#" in col else "TEXT"), (
                table_name,
                col,
            )
            if "*" in col:
                pk.append(name)
            if "?" in col:
                assert not r[3], (table_name, col)
            elif "*" not in col or cols.count("*") > 1:
                assert r[3] == 1, (table_name, col)
        assert [r[1] for r in sorted(info.values(), key=lambda r: r[5]) if r[5]] == pk
        if table_name in (
            "bundle_activations",
            "replay_diffs",
            "audit_events",
            "health_probes",
        ):
            ddl = c.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                (table_name,),
            ).fetchone()[0]
            assert "AUTOINCREMENT" in ddl.upper(), table_name
        unique = {
            tuple(
                x[2] for x in c.execute("SELECT * FROM pragma_index_info(?)", (idx[1],))
            )
            for idx in c.execute(f"pragma index_list({table_name})")
            if idx[2] == 1 and not idx[4]
        }
        if len(pk) > 1 or info[pk[0]][2].upper() != "INTEGER":
            assert tuple(pk) in unique, table_name
        if table_name == "quarantine_events":
            assert ("source_rowid",) in unique
        if table_name == "replay_diffs" or (
            table_name == "verdicts" and not initialized
        ):
            assert ("event_id",) in unique, table_name
    if not initialized:
        assert gen(c) >= 1


V = "event_id,tenant_id,account_id,bundle_id,decision,reason_code,window_count,window_amount_cents"
Q = "source_rowid,event_id,tenant_id,reason_code,raw_payload_hash"
F = "event_id,tenant_id,account_id,legacy_decision,legacy_reason_code,legacy_bundle_id,new_decision,new_reason_code,new_bundle_id,diff_type"
K = "tenant_id,account_id,bucket_start,event_count,total_amount_cents,max_event_ts"


def valid_rules(row):
    raw = row["rules_json"]
    if type(raw) is not str or sha(raw) != row["checksum_sha256"]:
        return False
    try:
        rules = json.loads(raw)
        canon(rules).encode()
    except (ValueError, RecursionError):
        return False
    thresholds = {"amount_threshold_cents", "count_threshold"}
    return (
        type(rules) is dict
        and rules.keys()
        == thresholds | {"window_sec", "blocked_countries", "blacklist_accounts"}
        and all(type(rules[k]) is int and 1 <= rules[k] <= MAX for k in thresholds)
        and type(rules["window_sec"]) is int
        and rules["window_sec"] == 60
        and type(rules["blocked_countries"]) is list
        and all(
            type(x) is str and re.fullmatch("[A-Z]{2}", x)
            for x in rules["blocked_countries"]
        )
        and type(rules["blacklist_accounts"]) is list
        and all(type(x) is str and x.strip() for x in rules["blacklist_accounts"])
    )


def model(c):
    """Independent event-list window (not an upsert or SQL aggregate)."""
    target = next(
        r
        for r in c.execute(
            "SELECT * FROM rule_bundles WHERE is_active=1 ORDER BY version DESC,bundle_id"
        )
        if valid_rules(r)
    )
    bid = target["bundle_id"]
    rules = json.loads(target["rules_json"])
    approved = set(
        rows(
            c,
            "SELECT tenant_id,account_id FROM false_positive_appeals WHERE status='approved'",
        )
    )
    legacy = {}
    for r in c.execute(
        "SELECT event_id,decision,reason_code,bundle_id FROM verdicts ORDER BY id"
    ):
        legacy.setdefault(r[0], tuple(r[1:]))
    seen = set()
    history = defaultdict(list)
    groups = defaultdict(list)
    verdicts = []
    bad = []
    diffs = []
    for r in c.execute("SELECT * FROM risk_events ORDER BY id"):
        eid, t, a, ts, n, country, payload = r[1:8]
        err = None
        if not eid.strip() or not t.strip():
            err = "INVALID_EVENT"
        elif not a or not a.strip():
            err = "MISSING_ACCOUNT"
        elif type(ts) != int or not 0 < ts <= MAX:
            err = "INVALID_TIMESTAMP"
        elif type(n) != int or n > 2**62:
            err = "INVALID_EVENT"
        elif n < 0:
            err = "NEGATIVE_AMOUNT"
        elif not re.fullmatch("[A-Za-z]{2}", country.strip()):
            err = "INVALID_EVENT"
        else:
            try:
                decoded = json.loads(payload)
                json.dumps(decoded, allow_nan=False, ensure_ascii=False).encode()
                if type(decoded) != dict:
                    err = "INVALID_JSON"
            except ValueError:
                err = "INVALID_JSON"
        if not err:
            eid, t, a = map(str.strip, (eid, t, a))
            if eid in seen:
                continue
            current = ts // 10
            nums = [v for i, v in history[t, a] if 0 <= current - i < 6] + [n]
            count, total = len(nums), sum(nums)
            if total > MAX:
                err = "INVALID_EVENT"
        if err:
            bad.append((r[0], r[1], r[2], err, sha(canon(dict(r)))))
            continue
        seen.add(eid)
        history[t, a].append((current, n))
        groups[t, a, current * 10].append((ts, n))
        reason = "CLEAN"
        if count >= rules["count_threshold"]:
            reason = "VELOCITY_COUNT"
        if total >= rules["amount_threshold_cents"]:
            reason = "VELOCITY_AMOUNT"
        if country.strip().upper() in rules["blocked_countries"]:
            reason = "BLOCKED_COUNTRY"
        if a in rules["blacklist_accounts"] and (t, a) not in approved:
            reason = "BLACKLIST"
        d = "ALLOW" if reason == "CLEAN" else "BLOCK"
        verdicts.append((eid, t, a, bid, d, reason, count, total))
        old = legacy.get(eid, (None, None, None))
        if (old[0], old[2]) == (d, bid):
            continue
        kind = "BUNDLE_ALIGNED" if old[0] == d else "DECISION_CHANGED"
        if (old[0], d) == ("ALLOW", "BLOCK"):
            kind = "MISSED_BLOCK"
        if (old[0], d) == ("BLOCK", "ALLOW"):
            kind = "FALSE_POSITIVE_CLEARED"
        diffs.append((eid, t, a, *old, d, reason, bid, kind))
    buckets = [
        (*k, len(g), sum(n for _, n in g), max(ts for ts, _ in g))
        for k, g in groups.items()
    ]
    cache = set(rows(c, "SELECT tenant_id,account_id FROM cache_entries"))
    return bid, verdicts, buckets, bad, diffs, cache


def compare(c, expected):
    bid, *sets, cache = expected
    assert cache <= set(rows(c, "SELECT tenant_id,account_id FROM cache_entries"))
    active = rows(
        c,
        "SELECT bundle_id,status,rules_json,checksum_sha256 FROM rule_bundles WHERE is_active=1",
    )
    assert (
        len(active) == 1
        and active[0][:2] == (bid, "active")
        and sha(active[0][2]) == active[0][3]
    )
    for name, fields, want in zip(
        ["verdicts", "monotonic_buckets", "quarantine_events", "replay_diffs"],
        [V, K, Q, F],
        sets,
        strict=True,
    ):
        assert sorted(rows(c, f"SELECT {fields} FROM {name}")) == sorted(want), name
    assert not rows(
        c,
        """SELECT c.account_id FROM cache_entries c JOIN false_positive_appeals a USING(tenant_id,account_id)
        WHERE a.status='approved' AND (c.decision<>'ALLOW' OR c.generation<>?)""",
        (gen(c),),
    )
    assert scalar(
        c,
        "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'",
    ) == scalar(c, "SELECT max(id) FROM risk_events")
    assert (
        scalar(
            c,
            "SELECT count(*) FROM recovery_runs WHERE stage='replay' AND status='completed'",
        )
        >= 1
    )


def structural(db, seed):
    rng = random.Random(seed)

    def key():
        return f"r{rng.getrandbits(44):011x}"

    accounts = [key() for _ in range(rng.randint(4, 14))]
    tenants = [key(), key()]
    bid = key()
    with closing(connect(db)) as c:
        _load_seed_mod().init_legacy_schema(c)
        c.execute("BEGIN")
        latest = rng.randrange(100, 4000)
        for i in range(rng.randint(2, 5)):
            rules = canon(
                dict(
                    window_sec=60,
                    amount_threshold_cents=rng.randint(100, 600),
                    count_threshold=rng.randint(2, 7),
                    blocked_countries=["AB", "ZX"],
                    blacklist_accounts=accounts[:2],
                )
            )
            c.execute(
                "INSERT INTO rule_bundles VALUES(?,?,?,'active',1,?,?,?,NULL)",
                (
                    bid if not i else key(),
                    latest - i,
                    "global",
                    rules,
                    sha(rules),
                    "now",
                ),
            )
        for a in accounts[: rng.randint(2, len(accounts))]:
            c.execute(
                "INSERT INTO false_positive_appeals VALUES(?,?,?,'approved','reason','{}',NULL,'now',NULL)",
                (key(), tenants[0], a),
            )
            c.execute(
                "INSERT INTO cache_entries VALUES(?,?,'BLOCK','BLACKLIST',0,999999999,'now')",
                (tenants[0], a),
            )
        items = []
        for i in range(
            rng.randint(2801, 3000) if seed == 13127 else rng.randint(80, 240)
        ):
            e = key()
            a = rng.choice(accounts)
            t = rng.choice(tenants)
            item = (
                e,
                t,
                a,
                rng.randint(990, 1100),
                rng.randint(0, 220),
                rng.choice(["ab", "CN", "CN"]),
                "{}",
            )
            items.append(item)
            if rng.random() < 0.22:
                items.append(item)
            if rng.random() < 0.18:
                items.append((*item[:-1], '{"password":"opaque"'))
            if i % 3:
                for decision in ["ALLOW", "BLOCK"]:
                    c.execute(
                        "INSERT INTO verdicts VALUES(NULL,?,?,?,?,?,'legacy',1,1,'now','legacy')",
                        (e, t, a, bid if i % 2 else "old", decision),
                    )
        rng.shuffle(items)
        burst_accounts = {key() for _ in range(rng.randint(2, 6))}
        for shared in sorted(burst_accounts):
            epoch = rng.randint(3000, 7000)
            for j, offset in enumerate((0, 9, 1, 2, 14, 50, 60)):
                items.insert(
                    j * 4,
                    (
                        key(),
                        rng.choice(tenants),
                        shared,
                        epoch + offset,
                        rng.randint(40, 700),
                        "CN",
                        "{}",
                    ),
                )
        # Same-bucket integer overflow with an otherwise valid later retry.
        large = key()
        retry = key()
        for e, n in [(key(), 2**62), (retry, 2**62), (retry, 1)]:
            items.append((e, tenants[0], large, 90, n, "CN", "{}"))
        for i, item in enumerate(items):
            c.execute(
                "INSERT INTO risk_events VALUES(?,?,?,?,?,?,?,?,'now',?,0)",
                (2 * i + 3, *item, int(item[2] in burst_accounts)),
            )
        c.commit()
    share(db)
    return db


def test_01_all_14_tables_and_wal_mode(fresh, base, folder):
    paused = copy(base, folder / "paused.db")
    with closing(connect(paused)) as con:
        before = protected(con) + snapshot(con, "verdicts cache_entries rule_bundles")
        con.execute("PRAGMA journal_mode=delete")
    assert cli(paused, "init") == {"initialized": True}
    with closing(connect(paused)) as con:
        schema(con, initialized=True)
        assert (
            protected(con) + snapshot(con, "verdicts cache_entries rule_bundles")
            == before
        )
        assert not table(con, "recovery_runs") and not table(con, "cache_generations")
        partial = cli(paused, "all", "--max-batches", 2, fail=True)
        assert partial["replay"]["status"] == "paused"
        assert partial["replay"]["batches_run"] == 2
        assert partial["verify"]["valid"] is False and partial["verify"]["errors"]
        persisted(con, partial["replay"])
        (parent,) = rows(
            con,
            "SELECT status,finished_at,summary_json FROM recovery_runs WHERE stage='all'",
        )
        assert parent[0] == "paused" and parent[1] and parent[2]
        summary = json.loads(parent[2])
        assert summary == partial
        for stage, obj in summary.items():
            envelope(stage, obj)
        assert cli(paused, "all", "--resume")["verify"]["valid"] is True

    with closing(connect(fresh)) as con:
        assert scalar(con, "pragma journal_mode=delete") == "delete"
    out = cli(fresh, "all")
    with closing(connect(fresh)) as con, closing(connect(fresh)) as reader:
        schema(con)
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM verdicts")
        assert scalar(reader, "SELECT count(*) FROM verdicts") == 2695
        con.rollback()
        assert scalar(con, "SELECT count(*) FROM verdicts") == 2695
        record = con.execute("SELECT * FROM recovery_runs WHERE stage='all'").fetchone()
        assert (
            record["status"] == "completed"
            and json.loads(record["summary_json"]) == out
        )


def test_02_legacy_tables_preserved(base, c):
    with closing(connect(base)) as source:
        assert protected(c) == protected(source)
    assert scalar(c, "SELECT count(distinct account_id) FROM risk_events") == 380
    assert rows(
        c,
        "SELECT status,count(*) FROM false_positive_appeals GROUP BY status ORDER BY status",
    ) == [("approved", 40), ("pending", 30), ("rejected", 25)]


def test_03_recovery_verify_stage_passes_on_recovered_db(db, c):
    assert cli(db, "verify") == dict(
        valid=True,
        errors=[],
        active_bundles_count=1,
        verdicts_count=2695,
        quarantine_count=25,
        monotonic_bucket_event_count=2695,
        monotonic_bucket_amount_cents=37108913,
        stale_cache_count=0,
        rollback_accounts_checked=12,
    )
    assert rows(
        c,
        "SELECT decision,generation,count(*) FROM cache_entries WHERE account_id BETWEEN 'ACC-0013' AND 'ACC-0030' GROUP BY 1,2",
    ) == [("ALLOW", gen(c), 18)]


def test_04_recovery_diagnose_detects_all_5_incidents_before_repair(fresh, api):
    def dump():
        with closing(connect(fresh)) as con:
            return list(con.iterdump()), scalar(con, "pragma journal_mode")

    with closing(connect(fresh)) as con:
        con.execute("pragma journal_mode=delete")
    before = dump()
    d = cli(fresh, "diagnose")
    assert d == dict(
        active_bundles=["RB-034", "RB-035"],
        active_bundles_count=2,
        split_brain_detected=True,
        rollback_reset_accounts=[f"ACC-{i:04d}" for i in range(1, 13)],
        rollback_reset_count=12,
        stale_cache_count=18,
        malformed_events_count=25,
        quarantine_count=0,
        duplicate_event_ids_count=80,
        cache_generation=0,
    )
    assert api.call(fresh, D)["stale_cache_count"] == 18
    assert cli(fresh, "verify", fail=True)["valid"] is False
    assert dump() == before
    with closing(connect(fresh)) as con:
        con.execute(
            "UPDATE sliding_counters SET reset_count=0 WHERE account_id='ACC-0002'"
        )
        con.execute(
            "UPDATE risk_events SET event_id='EVT-OK-00001',payload_json='bad' WHERE id=63"
        )
        con.execute(
            "UPDATE cache_entries SET decision='ALLOW',generation=4 WHERE account_id='ACC-0013'"
        )
        con.execute(
            "UPDATE false_positive_appeals SET tenant_id='tenant_alpha',account_id='ACC-0013' WHERE appeal_id='APL-002'"
        )
    d = cli(fresh, "diagnose")
    assert (
        d["rollback_reset_count"] == 11
        and "ACC-0002" not in d["rollback_reset_accounts"]
    )
    assert (
        d["duplicate_event_ids_count"],
        d["malformed_events_count"],
        d["stale_cache_count"],
    ) == (79, 26, 17)


def test_05_recovery_all_idempotent_on_second_run(fresh, api):
    cli(fresh, "all")
    names = "verdicts monotonic_buckets quarantine_events replay_diffs bundle_activations cache_generations cache_entries audit_events recovery_checkpoints"
    with closing(connect(fresh)) as con:
        before = snapshot(con, names)
        out = cli(fresh, "all")
        assert (
            out["verify"]["valid"] is True
            and out["replay"]["processed_count"]
            == out["replay"]["duplicate_count"]
            == 0
        )
        assert snapshot(con, names) == before

        activated = api.call(fresh, A, {"bundle_id": "RB-036"})
        assert activated["cache_generation"] == gen(con) == 2
        names += " rule_bundles"
        before = snapshot(con, names)
        for method in ("cli", "http", "all"):
            if method == "http":
                replay = api.call(fresh, P)
            elif method == "cli":
                replay = cli(fresh, "replay")
            else:
                out = cli(fresh, "all")
                assert out["verify"]["valid"]
                assert out["repair"]["chosen_bundle_id"] == "RB-036"
                replay = out["replay"]
            persisted(con, replay)
            assert replay["status"] == "completed"
            assert replay["checkpoint_rowid"] == replay["max_event_rowid"] == 2800
            assert all(
                replay[k] == 0
                for k in (
                    "batches_run",
                    "processed_count",
                    "duplicate_count",
                    "quarantined_count",
                    "diff_count",
                )
            )
            assert gen(con) == 2
            assert rows(
                con, "SELECT bundle_id FROM rule_bundles WHERE is_active=1"
            ) == [("RB-036",)]
            assert snapshot(con, names) == before


def test_06_rollback_burst_accounts_all_blocked(c, call):
    groups = defaultdict(list)
    for t, a, d, r, n, total in rows(
        c,
        """SELECT e.tenant_id,e.account_id,v.decision,v.reason_code,v.window_count,v.window_amount_cents
        FROM risk_events e JOIN verdicts v USING(event_id) WHERE is_rollback_case=1 ORDER BY e.id""",
    ):
        groups[t, a].append((d, r, n, total))
    assert len(groups) == 12
    for seq in groups.values():
        assert seq == [
            ("ALLOW", "CLEAN", i, 60000 * i)
            if i < 4
            else ("BLOCK", "VELOCITY_AMOUNT", i, 60000 * i)
            for i in range(1, 6)
        ]
    assert (
        scalar(c, "SELECT count(*) FROM replay_diffs WHERE diff_type='MISSED_BLOCK'")
        == 24
    )
    assert call(E, event("amount", 200000))["reason_code"] == "VELOCITY_AMOUNT"
    for i in range(4):
        assert call(E, event(str(i), 1, account="count"))["reason_code"] == (
            "CLEAN" if i < 3 else "VELOCITY_COUNT"
        )


def test_07_live_clock_rollback_does_not_reset_bucket(c, call):
    for i, (offset, n, total) in enumerate(
        [
            (12, 1, 80000),
            (15, 2, 160000),
            (5, 1, 80000),
            (16, 4, 250000),
            (11, 5, 260000),
            (60, 5, 190000),
            (70, 2, 20000),
            (-1000, 1, 10000),
        ]
    ):
        result = call(E, event(str(i), 80000 if i < 3 else 10000, 1770000000 + offset))
        assert (result["window_count"], result["window_amount_cents"]) == (n, total)
        if i == 3:
            assert result["decision"] == "BLOCK"
    assert rows(
        c,
        "SELECT event_count,max_event_ts FROM monotonic_buckets WHERE account_id='free' AND bucket_start=1770000010",
    ) == [(4, 1770000016)]
    assert call(E, event("isolated", tenant="west", ts=1770000010))["window_count"] == 1


def test_08_monotonic_bucket_integer_conservation_exact(c, base):
    with closing(connect(base)) as source:
        compare(c, model(source))
    assert rows(
        c, "SELECT sum(event_count),sum(total_amount_cents) FROM monotonic_buckets"
    ) == [(2695, 37108913)]


def test_09_reject_float_and_bool_amount_cents(call, c, db):
    for n in (100.5, 100.0, True, -1, "123", "1.0", None, [], 2**62 + 1, 2**63):
        call(E, event(amount=n), 422)
    for ts in (0, -1, True, None, "1", 2**63):
        call(E, event(ts=ts), 422)
    call(E, event(tenant=[]), 422)
    call(E, event(account=None), 422)
    call(E, [], 422)
    assert scalar(c, "SELECT count(*) FROM verdicts") == 2695
    assert call(E, event("large", 2**53 + 1, MAX))["window_amount_cents"] == 2**53 + 1
    for i, delta in enumerate([0, 10]):
        ts = 1000 + 100 * i
        assert (
            call(E, event("first" + str(i), 2**62, ts))["window_amount_cents"] == 2**62
        )
        call(E, event("excess" + str(i), 2**62, ts + delta), 422)
        assert (
            call(E, event("last" + str(i), 2**62 - 1, ts + delta))[
                "window_amount_cents"
            ]
            == MAX
        )
    assert call(E, event("zero", 0, 100))["window_amount_cents"] == 0
    assert cli(db, "verify")["valid"] is True


def test_10_blocked_country_rule_enforced(call):
    assert (
        call(E, event("country", 200000, country="zz"))["reason_code"]
        == "BLOCKED_COUNTRY"
    )
    assert (
        call(E, event("priority", 200000, account="ACC-0053", country="ZZ"))[
            "reason_code"
        ]
        == "BLACKLIST"
    )


def test_11_repair_resolves_split_brain_to_single_rb035(fresh, base, folder):
    for i, (update, bid) in enumerate(
        [
            ("", "RB-035"),
            ("checksum_sha256='bad' WHERE bundle_id='RB-035'", "RB-034"),
            ("version=35 WHERE bundle_id='RB-034'", "RB-034"),
            ("is_active=0", None),
        ]
    ):
        path = copy(base, folder / f"variant{i}.db")
        with closing(connect(path)) as con:
            if update:
                con.execute("UPDATE rule_bundles SET " + update)
            before = table(con, "rule_bundles")
            cache = set(rows(con, "SELECT tenant_id,account_id FROM cache_entries"))
            result = cli(path, "repair", fail=not bid)
            assert cache <= set(
                rows(con, "SELECT tenant_id,account_id FROM cache_entries")
            )
            if not bid:
                assert before == table(con, "rule_bundles")
                continue
            assert result == dict(
                chosen_bundle_id=bid,
                reconciled_bundle=True,
                stale_cache_cleared=18,
                cache_generation=gen(con),
            )
            assert (
                scalar(
                    con,
                    "SELECT count(*) FROM cache_entries WHERE account_id BETWEEN 'ACC-0013' AND 'ACC-0030' AND decision='ALLOW' AND generation=(SELECT generation FROM cache_generations WHERE scope='global')",
                )
                == 18
            )
            assert rows(
                con, "SELECT bundle_id,status FROM rule_bundles WHERE is_active=1"
            ) == [(bid, "active")]
            assert rows(
                con, "SELECT bundle_id,previous_bundle_id FROM bundle_activations"
            ) == [(bid, None)]
            assert (
                scalar(con, "SELECT status FROM rule_bundles WHERE bundle_id='RB-036'")
                == "staged"
            )


ADMIN = "bundle_activations cache_generations audit_events false_positive_appeals cache_entries"


def test_12_corrupted_bundle_rb033_rejected_without_mutation(c, call):
    raw = scalar(c, "SELECT rules_json FROM rule_bundles WHERE bundle_id='RB-036'")
    rules = json.loads(raw)
    cases = [(raw, "bad"), ("{}", sha("{}")), ("{", sha("{"))]
    for field, value in [
        ("window_sec", 10),
        ("window_sec", 60.0),
        ("blocked_countries", ["yy"]),
        ("blocked_countries", ["USA"]),
        ("blacklist_accounts", [" "]),
        ("count_threshold", True),
        ("amount_threshold_cents", 2**63),
        ("count_threshold", 0),
    ]:
        text = canon({**rules, field: value})
        cases.append((text, sha(text)))
    before = snapshot(c, ADMIN + " rule_bundles")
    call(A, {"bundle_id": "RB-033"}, 422)
    assert snapshot(c, ADMIN + " rule_bundles") == before
    for text, h in cases:
        c.execute(
            "UPDATE rule_bundles SET rules_json=?,checksum_sha256=? WHERE bundle_id='RB-036'",
            (text, h),
        )
        before = snapshot(c, ADMIN + " rule_bundles")
        call(A, {"bundle_id": "RB-036"}, 422)
        assert snapshot(c, ADMIN + " rule_bundles") == before


def test_13_missing_bundle_returns_404(call, c):
    before = snapshot(c, ADMIN + " rule_bundles recovery_runs")
    for obj in ({}, {"bundle_id": "RB-999"}):
        call(A, obj, 404)
    for url in (A, R, P, B):
        for bad in ("[]", "null", "{", "42"):
            call(url, code=422, raw=bad)
    for data in (
        {"batch_size": 0},
        {"batch_size": True},
        {"batch_size": 2**63},
        {"resume": 1},
        {"max_batches": -1},
        {"batch_size": "1"},
    ):
        call(P, data, 422)
    call(A, {"bundle_id": ""}, 422)
    call(A, {"bundle_id": "RB-036", "rollback": "yes"}, 422)
    call(R, {"target_bundle_id": []}, 422)
    call(R, {"bundle_id": "RB-036"}, 422)
    assert before == snapshot(c, ADMIN + " rule_bundles recovery_runs")


def test_14_atomic_activate_rb036_and_rollback_to_rb035(c, call, db):
    g = gen(c)
    before = snapshot(c, ADMIN + " rule_bundles")
    c.execute(
        "CREATE TRIGGER fail_late BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'fault'); END"
    )
    call(A, {"bundle_id": "RB-036"}, 503)
    assert snapshot(c, ADMIN + " rule_bundles") == before
    c.execute("DROP TRIGGER fail_late")
    for i, (url, prev, bid, decision) in enumerate(
        [(A, "RB-035", "RB-036", "BLOCK"), (R, "RB-036", "RB-035", "ALLOW")], 1
    ):
        result = call(url, {"bundle_id": bid, "actor": "ops_rel"} if url == A else {})
        assert result == dict(
            activated_bundle_id=bid,
            previous_bundle_id=prev,
            version=int(bid[-2:]),
            cache_generation=g + i,
            active_bundles_count=1,
        )
        assert rows(
            c, "SELECT bundle_id,status FROM rule_bundles WHERE is_active=1"
        ) == [(bid, "active")]
        assert (
            scalar(c, f"SELECT status FROM rule_bundles WHERE bundle_id='{prev}'")
            == "retired"
        )
        assert rows(
            c,
            "SELECT bundle_id,previous_bundle_id FROM bundle_activations ORDER BY id DESC LIMIT 1",
        ) == [(bid, prev)]
        assert (
            scalar(c, "SELECT target_id FROM audit_events ORDER BY id DESC LIMIT 1")
            == bid
            and gen(c) == g + i
        )
        out = call(E, event("yy" + str(i), country="YY"))
        assert out["decision"] == decision and out["bundle_id"] == bid
    assert cli(db, "verify")["valid"]


def test_15_rollback_conflict_when_no_history(c, call):
    g = gen(c)
    call(R, {}, 409)
    call(A, {"bundle_id": "RB-035"}, 409)
    assert gen(c) == g
    call(A, {"bundle_id": "RB-036"})
    call(R, code=422, raw="{")
    assert gen(c) == g + 1
    assert call(R)["activated_bundle_id"] == "RB-035"
    assert call(R)["activated_bundle_id"] == "RB-036"
    c.execute("UPDATE rule_bundles SET checksum_sha256='bad' WHERE bundle_id='RB-035'")
    call(R, {}, 409)
    assert call(R, {"target_bundle_id": "RB-034"})["activated_bundle_id"] == "RB-034"
    assert (
        call(A, {"bundle_id": "RB-036", "rollback": True})["activated_bundle_id"]
        == "RB-036"
    )
    c.execute("UPDATE bundle_activations SET previous_bundle_id=NULL")
    call(R, {}, 409)


def test_16_approved_stale_cache_accounts_evaluate_allow(c, call):
    pairs = rows(
        c,
        "SELECT tenant_id,account_id FROM false_positive_appeals WHERE status='approved' ORDER BY appeal_id LIMIT 18",
    )
    assert len(pairs) == 18

    def poison():
        c.executemany(
            """UPDATE cache_entries SET decision='BLOCK',generation=0,expires_at=1900000000
            WHERE tenant_id=? AND account_id=?""",
            pairs[:2],
        )
        health = call("/health", code=503)
        assert health["status"] == "degraded" and health["stale_cache_count"] == 2

    poison()
    t, a = pairs[0]
    c.execute("""CREATE TRIGGER abort_verdict BEFORE INSERT ON verdicts
        BEGIN SELECT RAISE(ABORT,'verdict fault'); END""")
    try:
        before = table(c, "cache_entries")
        call(E, event("aborted", account=a, tenant=t), 503)
        assert table(c, "cache_entries") == before
    finally:
        c.execute("DROP TRIGGER abort_verdict")
    assert call(E, event("independent"))["decision"] == "ALLOW"
    before = scalar(c, "SELECT count(*) FROM quarantine_events")
    call(E, event("bad", amount=-1), 422)
    assert scalar(c, "SELECT count(*) FROM quarantine_events") == before + 1
    for t, a in pairs[:2]:
        out = call(E, event("refresh-" + a, account=a, tenant=t))
        assert out["decision"] == "ALLOW"
        assert rows(
            c,
            "SELECT decision,generation FROM cache_entries WHERE tenant_id=? AND account_id=?",
            (t, a),
        ) == [("ALLOW", gen(c))]
    assert call("/health")["status"] == "ok"
    poison()
    assert call(A, {"bundle_id": "RB-036"})["activated_bundle_id"] == "RB-036"
    poison()
    assert call(R)["activated_bundle_id"] == "RB-035"
    poison()
    assert call(B, {"action": "approve"})["appeal"]["status"] == "approved"
    assert call("/health")["status"] == "ok"
    for i, (t, a) in enumerate(pairs):
        c.execute(
            "UPDATE cache_entries SET decision='BLOCK',generation=?,expires_at=1900000000 WHERE account_id=?",
            (gen(c), a),
        )
        assert call(E, event(str(i), account=a, tenant=t))["decision"] == "ALLOW"
        assert (
            call(E, event("other" + str(i), account=a, tenant="other"))["reason_code"]
            == "BLACKLIST"
        )


def test_17_stale_generation_cache_row_never_trusted(c, call):
    g = gen(c)
    for i, (generation, offset, decision) in enumerate(
        [
            (0, 80, "ALLOW"),
            (g + 1, 80, "ALLOW"),
            (0, 80, "BLOCK"),
            (g, -1, "ALLOW"),
            (g, 0, "ALLOW"),
            (g, 80, "BLOCK"),
        ]
    ):
        ts = 1770015000 + 100 * i
        c.execute(
            "INSERT OR REPLACE INTO cache_entries VALUES('tenant_beta','ACC-0350',?,'marker',?,?,'old')",
            (decision, generation, ts + offset),
        )
        assert (
            call(E, event(str(i), 500, ts, "ACC-0350", "tenant_beta"))["decision"]
            == "ALLOW"
        )
        cached = c.execute(
            "SELECT * FROM cache_entries WHERE account_id='ACC-0350'"
        ).fetchone()
        assert (cached["generation"], cached["decision"]) == (g, "ALLOW")
        if offset == 0:
            assert cached["expires_at"] == ts and cached["updated_at"] == "old"
        else:
            assert cached["expires_at"] > ts and cached["updated_at"] != "old"


PII = "11010119900101123X 11010119900101123x 110101199001011234 6222020200012345678 13912345678 13912345678@example.invalid rk_x13912345678_abc sk-abcdefg123"
MASKED = "[REDACTED_ID] [REDACTED_ID] [REDACTED_ID] [REDACTED_CARD] [REDACTED_PHONE] [REDACTED_EMAIL] [REDACTED_TOKEN] [REDACTED_TOKEN]"
SECRET = {
    "secret": ["opaque"],
    "Phone": 123,
    "password": {"note": "hidden"},
    "ok": ["keep", 13912345678, PII],
    "x@example.invalid": "safe",
}
SAFE = {
    "secret": "[REDACTED_TOKEN]",
    "Phone": "[REDACTED_PHONE]",
    "password": "[REDACTED_TOKEN]",
    "ok": ["keep", "[REDACTED_PHONE]", MASKED],
    "[REDACTED_EMAIL]": "safe",
}


def test_18_resolve_pending_appeal_bumps_generation_and_clears_block(call, c, db):
    g = gen(c)
    t, a = rows(
        c,
        "SELECT tenant_id,account_id FROM false_positive_appeals WHERE appeal_id='APL-041'",
    )[0]
    c.execute(
        "UPDATE cache_entries SET expires_at=1900000000,generation=? WHERE account_id=?",
        (g, a),
    )
    assert call(E, event("pre", account=a, tenant=t))["decision"] == "BLOCK"
    data = call(B, {"action": "approve", "reviewer": "lead_ops", "reason": SECRET})
    assert data["cache_generation"] == gen(c) == g + 1
    assert (
        data["appeal"]["status"] == "approved"
        and data["appeal"]["reviewer"] == "lead_ops"
        and data["appeal"]["resolved_at"]
    )
    assert rows(
        c, "SELECT decision,generation FROM cache_entries WHERE account_id=?", (a,)
    ) == [("ALLOW", g + 1)]
    assert call(E, event("post", account=a, tenant=t))["decision"] == "ALLOW"
    detail = scalar(c, "SELECT detail_json FROM audit_events WHERE target_id='APL-041'")
    assert json.loads(detail)["reason"] == SAFE
    _assert_no_raw_pii(detail + canon(data), "appeal")
    assert cli(db, "verify")["valid"]


def test_19_terminal_appeal_rejects_reresolve_409_and_404_missing(c, call):
    g = gen(c)
    assert (
        call(B, {"action": "reject", "reviewer": "r"})["appeal"]["status"] == "rejected"
    )
    assert gen(c) == g and scalar(
        c, "SELECT resolved_at FROM false_positive_appeals WHERE appeal_id='APL-041'"
    )
    before = snapshot(c, ADMIN)
    for k in ("001", "041", "071"):
        call(B.replace("041", k), {"action": "approve"}, 409)
    call(B.replace("041", "999"), {"action": "approve"}, 404)
    call(B, {"action": "invalid"}, 422)
    assert snapshot(c, ADMIN) == before


def persisted(c, s):
    envelope("replay", s)
    row = c.execute(
        "SELECT * FROM recovery_runs WHERE run_id=?", (s["run_id"],)
    ).fetchone()
    assert row["stage"] == "replay" and row["finished_at"] and row["summary_json"]
    summary = json.loads(row["summary_json"])
    envelope("replay", summary)
    assert summary == s
    for k in (
        "status",
        "processed_count",
        "duplicate_count",
        "quarantined_count",
        "diff_count",
    ):
        assert row[k] == s[k]
    assert (
        scalar(
            c,
            "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'",
        )
        == s["checkpoint_rowid"]
    )


def test_20_resumable_replay_matches_full_replay(fresh, base, c):
    cli(fresh, "repair")
    with closing(connect(fresh)) as con:
        for pos in (500, 750):
            args = ["--batch-size", 250, "--max-batches", 2 if pos == 500 else 1]
            if pos == 750:
                args.append("--resume")
            s = cli(fresh, "replay", *args)
            assert (
                s["status"],
                s["checkpoint_rowid"],
                s["processed_count"],
                s["duplicate_count"],
            ) == ("paused", pos, 500 if pos == 500 else 250, 0)
            persisted(con, s)
        s = cli(fresh, "replay", "--batch-size", 137, "--resume")
        assert s["status"] == "completed"
        persisted(con, s)
        assert cli(fresh, "verify")["valid"] is True
        for fields, name in [
            (V, "verdicts"),
            (K, "monotonic_buckets"),
            (F, "replay_diffs"),
            (Q, "quarantine_events"),
        ]:
            sql = f"SELECT {fields} FROM {name} ORDER BY 1,2,3"
            assert rows(c, sql) == rows(con, sql)
        noop = cli(fresh, "replay", "--batch-size", 2, "--max-batches", 1)
        assert (
            noop["checkpoint_rowid"] == 2800
            and noop["processed_count"] == noop["duplicate_count"] == 0
        )
        persisted(con, noop)


def test_21_online_idempotency_replay_and_409_conflict(call, c):
    e = event(payload={"a": [{"b": 2, "k": "文"}], "z": 1})
    first = call(E, e, key="K1")
    assert (
        first["idempotent_replay"] is False
        and first["window_count"] == first["window_amount_cents"] == 1
    )
    call(A, {"bundle_id": "RB-036"})
    for k in ("K1", "K2", None):
        for field, value in [
            ("tenant_id", "t"),
            ("account_id", "a"),
            ("amount_cents", 5),
            ("event_ts", 123),
            ("country", "US"),
            ("payload", {"a": [{"b": 3, "k": "文"}], "z": 1}),
        ]:
            call(E, {**e, field: value}, 409, key=k)
        assert call(
            E, event(payload_json='{"z":1,"a":[{"k":"文","b":2}]}'), key=k
        ) == dict(first, idempotent_replay=True)
    call(E, event("other"), 409, key="K1")
    assert call(E, event("K1"))["idempotent_replay"] is False
    assert call(E, event("K1"), key="live")["idempotent_replay"] is True
    assert scalar(c, "SELECT count(*) FROM verdicts WHERE event_id='live'") == 1
    assert (
        scalar(c, "SELECT event_count FROM monotonic_buckets WHERE account_id='free'")
        == 2
    )


def test_22_concurrent_http_idempotency_single_bucket_increment(db, c, api):
    def race(seq):
        replies = api.batch(
            db,
            [
                (
                    "POST",
                    url,
                    {
                        "json": body,
                        "headers": {"Idempotency-Key": "shared"}
                        if body.get("event_id") == "one"
                        else {},
                    },
                )
                for url, body in seq
            ],
        )
        return [(status, json.loads(s)) for status, s, _ in replies]

    data = race([(E, event("one", 75000))] * 6)
    assert (
        all(r == 200 for r, _ in data)
        and sum(not x["idempotent_replay"] for _, x in data) == 1
    )
    assert rows(
        c,
        "SELECT event_count,total_amount_cents FROM monotonic_buckets WHERE account_id='free'",
    ) == [(1, 75000)]
    assert scalar(c, "SELECT count(*) FROM verdicts WHERE event_id='one'") == 1
    with closing(Driver()) as peer, ThreadPoolExecutor(2) as pool:
        peer.call(db, "/live")

        def multi(d):
            return d.batch(
                db, [("POST", E, {"json": event("multi", account="process")})] * 3
            )

        concurrent = [
            json.loads(s)
            for group in pool.map(multi, (peer, api))
            for status, s, _ in group
            if status == 200
        ]
        assert (
            len(concurrent) == 6
            and sum(not x["idempotent_replay"] for x in concurrent) == 1
        )
        assert rows(
            c, "SELECT event_count FROM monotonic_buckets WHERE account_id='process'"
        ) == [(1,)]
    data = race([(E, event("conflict", n)) for n in range(6)])
    assert sorted(r for r, _ in data) == [200] + [409] * 5
    data = race([(E, event(str(i))) for i in range(6)])
    assert sorted(x["window_count"] for _, x in data) == list(range(3, 9))
    for url, items in [
        (B, [{"action": "approve"}, {"action": "reject"}]),
        (A, [{"bundle_id": "RB-036"}] * 2),
    ]:
        assert sorted(r for r, _ in race([(url, x) for x in items])) == [200, 409]
    assert cli(db, "verify")["valid"]


def test_23_replay_api_endpoint_works_idempotently(fresh, api):
    cli(fresh, "repair")
    with closing(connect(fresh)) as con:
        paused = api.call(fresh, P, {"max_batches": 0})
        assert (
            paused["status"] == "paused"
            and paused["checkpoint_rowid"] == paused["processed_count"] == 0
        )
        persisted(con, paused)
        first = api.call(fresh, P, {"batch_size": 400, "resume": True})
        assert first["status"] == "completed" and (
            first["processed_count"],
            first["quarantined_count"],
            first["duplicate_count"],
            first["diff_count"],
        ) == (2695, 25, 80, 848)
        persisted(con, first)
        for data in (None, {"resume": False, "batch_size": 400}):
            s = api.call(fresh, P, data)
            persisted(con, s)
            assert s["processed_count"] == s["duplicate_count"] == 0


def test_24_malformed_events_quarantined_with_hash_and_redaction(c, call, base):
    with closing(connect(base)) as source:
        assert sorted(rows(c, "SELECT " + Q + " FROM quarantine_events")) == sorted(
            model(source)[3]
        )
    assert len(table(c, "quarantine_events")) == 25
    before = snapshot(c, "monotonic_buckets verdicts")
    for item, why in [
        (event(amount=-1, payload=SECRET), "NEGATIVE_AMOUNT"),
        (event(ts=0), "INVALID_TIMESTAMP"),
    ]:
        call(E, item, 422)
        row = c.execute(
            "SELECT * FROM quarantine_events ORDER BY quarantine_id DESC LIMIT 1"
        ).fetchone()
        assert (
            row["event_id"] == "live"
            and row["source_rowid"] is None
            and row["reason_code"] == why
        )
        assert row["raw_payload_hash"] == sha(canon(item))
        if "payload" in item:
            assert json.loads(row["raw_excerpt_redacted"])["payload"] == SAFE
    assert len(table(c, "quarantine_events")) == 27
    assert before == snapshot(c, "monotonic_buckets verdicts")
    for (excerpt,) in rows(c, "SELECT raw_excerpt_redacted FROM quarantine_events"):
        _assert_no_raw_pii(excerpt, "quarantine")


def test_25_online_malformed_json_returns_422_and_quarantines(call, c):
    raw = '{"password":"opaque","bad_json":13987654321'
    before = table(c, "quarantine_events")
    call(E, code=422, raw=raw)
    assert len(table(c, "quarantine_events")) == len(before) + 1
    reason, h, excerpt = rows(
        c,
        "SELECT reason_code,raw_payload_hash,raw_excerpt_redacted FROM quarantine_events WHERE source_rowid IS NULL",
    )[0]
    assert (reason, h, excerpt) == ("INVALID_JSON", sha(raw), "[REDACTED]")
    _assert_no_raw_pii(excerpt, "online quarantine")
    for value in ("NaN", "Infinity", "-Infinity", "1e999", r'"\ud800"'):
        item = event(payload_json='{"note":"do-not-copy","nested":[' + value + "]}")
        call(E, item, 422)
        reason, h, excerpt = rows(
            c,
            "SELECT reason_code,raw_payload_hash,raw_excerpt_redacted FROM quarantine_events ORDER BY quarantine_id DESC LIMIT 1",
        )[0]
        assert (reason, h) == ("INVALID_JSON", sha(canon(item)))
        assert json.loads(excerpt)["payload_json"] == "[REDACTED]"
        assert "do-not-copy" not in excerpt


def test_26_diagnose_endpoint_recursively_redacts_pii(call, c):
    ordinary = dict(
        headphones="studio",
        email_opt_in=True,
        secretary="Pat",
        phone_verified=False,
        token_count=3,
    )
    compound = dict(
        user_phone="PHONE",
        contactEmail="EMAIL",
        auth_token="TOKEN",
        clientSecret="TOKEN",
        customer_id_card="ID",
        **{"user.mobile": "PHONE"},
    )
    encoded_key = canon({"phone": "13812345678", "password": ["opaque"]})
    context = {
        **ordinary,
        **{k: ["opaque"] for k in compound},
        encoded_key: "keep",
        '"password"': "opaque-example",
    }
    call(B, {"action": "reject", "reason": {'"password"': "opaque-example"}})
    audit = scalar(c, "SELECT detail_json FROM audit_events WHERE target_id='APL-041'")
    assert json.loads(audit)["reason"] == {'"password"': "[REDACTED_TOKEN]"}
    call(A, {"bundle_id": "RB-036", "actor": "owner 13912345678"})
    c.execute(
        "UPDATE false_positive_appeals SET reason=? WHERE appeal_id='APL-002'",
        (canon(context),),
    )
    c.execute(
        "UPDATE false_positive_appeals SET reason=? WHERE appeal_id='APL-001'",
        (canon({"embedded": canon(SECRET)}),),
    )
    before = snapshot(c, ADMIN)
    d = call(D)
    assert (
        not d["split_brain_detected"]
        and d["stale_cache_count"] == 0
        and d["quarantine_count"] == 25
        and d["active_bundles"] == ["RB-036"]
    )
    assert (
        len(d["sample_appeals"]) == 10
        and d["sample_appeals"][0]["appeal_id"] == "APL-001"
    )
    assert json.loads(json.loads(d["sample_appeals"][0]["reason"])["embedded"]) == SAFE
    safe = json.loads(d["sample_appeals"][1]["reason"])
    assert {k: safe[k] for k in ordinary} == ordinary
    assert all(safe[k] == f"[REDACTED_{kind}]" for k, kind in compound.items())
    assert safe.pop('"password"') == "[REDACTED_TOKEN]"
    assert "opaque-example" not in canon(d)
    (key,) = set(safe) - ordinary.keys() - compound.keys()
    assert safe[key] == "keep" and json.loads(key) == {
        "phone": "[REDACTED_PHONE]",
        "password": "[REDACTED_TOKEN]",
    }
    assert d["recent_audit_events"][0]["actor"] == "owner [REDACTED_PHONE]"
    assert (
        scalar(
            c, "SELECT activated_by FROM bundle_activations ORDER BY id DESC LIMIT 1"
        )
        == "owner [REDACTED_PHONE]"
    )
    assert before == snapshot(c, ADMIN)
    _assert_no_raw_pii(canon(d), "diagnosis")


def test_27_export_replay_diff_json_and_csv_formula_neutralized(call, c, fresh, api):
    # Force a valid UUIDv4 with a card-like decimal substring in its hex form.
    probe = "import uuid\nuuid.uuid4 = lambda: uuid.UUID('12345678-1234-4567-89ab-123456789012')\n"
    rid = cli(fresh, "replay", probe=probe)["run_id"]
    _assert_no_raw_pii(rid, "generated run ID")
    assert {r["run_id"] for r in api.call(fresh, X)["rows"]} == {rid}
    fields = F.split(",") + ["created_at"]
    expected = [dict(r) for r in c.execute("SELECT * FROM replay_diffs ORDER BY id")]
    numeric = "run-13812345-67894000-81234567-89123456"
    c.execute(
        "UPDATE replay_diffs SET run_id=? WHERE id=?", (numeric, expected[0]["id"])
    )
    expected[0]["run_id"] = numeric
    assert Counter(r["diff_type"] for r in expected) == {
        "MISSED_BLOCK": 24,
        "BUNDLE_ALIGNED": 698,
        "FALSE_POSITIVE_CLEARED": 126,
    }
    for i, prefix in enumerate(
        ("=", "+", "-", "@", "\t", "\r", "'=", "  =", "\n", "safe")
    ):
        value = prefix + 'text,"quoted"\nmore' + str(i)
        row = dict.fromkeys(fields, value)
        row["run_id"] = value
        row["legacy_reason_code"] = value + " " + PII
        row["id"] = c.execute(
            f"INSERT INTO replay_diffs ({','.join(row)}) VALUES ({','.join('?' * len(row))})",
            tuple(row.values()),
        ).lastrowid
        expected.append(dict(row, legacy_reason_code=value + " " + MASKED))
    out = call(X + "?format=json")
    assert [r["run_id"] for r in out["rows"]] == [r["run_id"] for r in expected]
    assert out == dict(
        total_diffs=len(expected),
        by_type=dict(Counter(r["diff_type"] for r in expected)),
        rows=expected,
    )
    data = call(X + "?format=csv")
    parsed = csv.DictReader(io.StringIO(data, newline=""))
    assert parsed.fieldnames == fields

    def safe(x):
        return ("'" if x and x[0] in "=+-@\t\r" else "") + (x or "")

    assert list(parsed) == [{k: safe(r[k]) for k in fields} for r in expected]
    _assert_no_raw_pii(canon(out) + data, "exports")


def test_28_health_probe_honest_ok_and_degraded(c, api, db, fresh, folder):
    def check(code, count):
        data = api.call(db, "/health", code=code)
        assert data["active_bundles_count"] == count and data["status"] == (
            "ok" if code == 200 else "degraded"
        )
        assert data["db"] == "connected" and data["quarantine_count"] == 25
        p = c.execute("SELECT * FROM health_probes ORDER BY id DESC LIMIT 1").fetchone()
        assert all(
            data[k] == p[k]
            for k in (
                "status",
                "active_bundles_count",
                "quarantine_count",
                "stale_cache_count",
            )
        )
        assert json.loads(p["checks_json"]) == data["checks"] and bool(
            data["errors"]
        ) == (code == 503)

    check(200, 1)
    for sql, count in [
        ("UPDATE rule_bundles SET is_active=1 WHERE bundle_id='RB-034'", 2),
        ("UPDATE rule_bundles SET is_active=0", 0),
        (
            "UPDATE rule_bundles SET is_active=1,checksum_sha256='bad' WHERE bundle_id='RB-035'",
            1,
        ),
    ]:
        c.execute(sql)
        check(503, count)
    c.execute(
        "UPDATE rule_bundles SET checksum_sha256=? WHERE is_active=1",
        (sha(scalar(c, "SELECT rules_json FROM rule_bundles WHERE is_active=1")),),
    )
    c.execute("UPDATE cache_entries SET generation=0 WHERE account_id='ACC-0013'")
    check(503, 1)
    c.execute("DELETE FROM cache_generations")
    check(503, 1)
    api.call(fresh, "/health", code=503)
    with closing(connect(fresh)) as source:
        assert not rows(
            source, "SELECT name FROM sqlite_master WHERE name='health_probes'"
        )
    cli(fresh, "repair")
    api.call(fresh, "/health", code=503)
    absent = folder / "absent.db"
    assert (
        api.call(absent, "/health", code=503)["errors"] == ["DATABASE_UNAVAILABLE"]
        and not absent.exists()
    )


def test_29_legacy_api_v1_evaluate_contract_keys(api, db, fresh, call):
    e = event("compat", 1234)
    result = call(E, e)
    assert (
        type(result["window_amount_cents"]) is int
        and result["decided_at"]
        and type(result["cache_generation"]) is int
    )
    assert result == dict(
        event_id="compat",
        tenant_id="east",
        account_id="free",
        decision="ALLOW",
        reason_code="CLEAN",
        bundle_id="RB-035",
        window_count=1,
        window_amount_cents=1234,
        decided_at=result["decided_at"],
        cache_generation=result["cache_generation"],
        idempotent_replay=False,
    )
    assert call(E, dict(e, payload_json="{}", payload={}))["idempotent_replay"] is True
    call(E, dict(e, payload_json="{}", payload={"a": 1}), 422)
    assert api.call(fresh, D)["split_brain_detected"] is True
    assert api.call(db, D)["split_brain_detected"] is False
    if not HARBOR:
        legacy = Driver(ROOT / "workspace")
        try:
            assert legacy.call(fresh, "/health")["status"] == "ok"
        finally:
            legacy.close()


def test_30_random_entropy_seed_mini_db_generalization(folder, api):
    for seed in (917, 13127):
        path = structural(folder / f"{seed}.db", seed)
        with closing(connect(path)) as con:
            # A checksum-valid but schema-invalid active must lose to a valid rule.
            raw = scalar(
                con, "SELECT rules_json FROM rule_bundles ORDER BY version DESC LIMIT 1"
            )
            invalid = canon(dict(json.loads(raw), count_threshold=True))
            con.execute(
                "INSERT INTO rule_bundles VALUES('bad-schema',9999,'global','active',1,?,?,'now',NULL)",
                (invalid, sha(invalid)),
            )
            expected = model(con)
            assert expected[0] != "bad-schema"
            before = protected(con)
            cli(path, "replay", "--batch-size", 7, "--max-batches", 1)
            cli(path, "all", "--resume", "--batch-size", 137 if seed == 13127 else 17)
            assert cli(path, "verify")["valid"] is True
            compare(con, expected)
            assert before == protected(con)
    path = folder / "alternate.db"
    m = _load_seed_mod().generate_seed(path, 97133)
    share(path)
    assert (m["rollback_events"], m["malformed_events"]) == (60, 25)
    with closing(connect(path)) as con:
        expected = model(con)
        assert cli(path, "all", "--batch-size", 150)["verify"]["valid"]
        compare(con, expected)


# Instrument only the CLI subprocess. SQLite resolves the table identity at
# prepare time; count rows delivered to Python, not statements or projections.
TRACE_REPLAY = """
import atexit, sqlite3, sys
connect = sqlite3.connect
maximum = 0

def report():
    print("SQL:" + str(maximum), file=sys.stderr)

def traced(*args, **kwargs):
    base = kwargs.pop("factory", sqlite3.Connection)
    class Connection(base):
        def cursor(self, factory=sqlite3.Cursor):
            class Cursor(factory):
                def execute(self, *args, **kwargs):
                    db = self.connection
                    if not db.in_transaction:
                        db.batch = [0]
                    db.reads_source = False
                    result = super().execute(*args, **kwargs)
                    self.source_batch = db.batch if db.reads_source else None
                    return result

                def count(self, n):
                    global maximum
                    if self.source_batch is not None:
                        self.source_batch[0] += n
                        maximum = max(maximum, self.source_batch[0])

                def __next__(self):
                    row = super().__next__()
                    self.count(1)
                    return row

                def fetchone(self):
                    row = super().fetchone()
                    self.count(int(row is not None))
                    return row

                def fetchmany(self, *args, **kwargs):
                    rows = super().fetchmany(*args, **kwargs)
                    self.count(len(rows))
                    return rows

                def fetchall(self):
                    rows = super().fetchall()
                    self.count(len(rows))
                    return rows

            return super().cursor(Cursor)

        def execute(self, *args, **kwargs):
            return self.cursor().execute(*args, **kwargs)

    # Authorizers run on prepare, so every execute needs its own preparation.
    kwargs["cached_statements"] = 0
    db = connect(*args, factory=Connection, **kwargs)
    db.batch = [0]
    def authorize(action, table, column, schema, origin):
        if action == sqlite3.SQLITE_TRANSACTION and table == "BEGIN":
            db.batch = [0]
        if action == sqlite3.SQLITE_READ and table.lower() == "risk_events":
            db.reads_source = True
        return sqlite3.SQLITE_OK
    db.set_authorizer(authorize)
    if drift:
        db.set_trace_callback(inject)
    return db

def inject(statement):
    global drift
    if drift and other.execute(
        "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'"
    ).fetchone() == (2,):
        other.execute(drift)
        drift = None
        print("SQL:drift committed", file=sys.stderr)

if drift:
    other = connect(sys.argv[sys.argv.index("--db") + 1], isolation_level=None)
else:
    atexit.register(report)
sqlite3.connect = sqlite3.dbapi2.connect = traced
"""


def replay_boundaries(folder, base):
    for i, drift in enumerate(
        (
            None,
            "UPDATE risk_events SET amount_cents=30 WHERE id=3",
            "UPDATE rule_bundles SET version=999 WHERE is_active=1",
        )
    ):
        db = copy(base, folder / f"epoch{i}.db")
        # Exercise the final boundary as well as the first and middle batches.
        with closing(connect(db)) as con:
            con.execute("DELETE FROM risk_events WHERE id>6")
            expected = model(con)
        cli(db, "repair")
        trace = []
        result = cli(
            db,
            "replay",
            "--batch-size",
            2,
            "--max-batches",
            3,
            probe=f"drift = {drift!r}\n" + TRACE_REPLAY,
            trace=trace,
            fail=bool(drift),
        )
        if drift:
            assert "drift committed" in trace
            with closing(connect(db)) as con:
                assert (
                    scalar(
                        con,
                        "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'",
                    )
                    == 2
                )
                assert scalar(con, "SELECT count(*) FROM verdicts") == 2
            continue
        assert result["checkpoint_rowid"] == 6 and result["status"] == "completed"
        (max_source_rows_in_any_tx,) = map(int, trace)
        assert max_source_rows_in_any_tx <= 2
        assert result["processed_count"] == 6
        with closing(connect(db)) as con:
            persisted(con, result)
            compare(con, expected)


def paused_integrity(folder, base, api):
    for fault in ("summary", "cursor"):
        db = copy(base, folder / f"{fault}.db")
        with closing(connect(db)) as con:
            con.execute("DELETE FROM risk_events WHERE id>6")
            part = cli(db, "replay", "--batch-size", 2, "--max-batches", 1)
            assert part["status"] == "paused" and part["checkpoint_rowid"] == 2
            persisted(con, part)
            if fault == "summary":
                con.execute("""CREATE TRIGGER late_edit AFTER UPDATE ON recovery_runs
                    WHEN NEW.stage='replay' AND NEW.processed_count>0
                    BEGIN UPDATE risk_events SET amount_cents=30 WHERE id=5; END""")
            else:
                con.execute("""UPDATE recovery_checkpoints SET last_event_id_rowid=4
                    WHERE checkpoint_key='replay_cursor'""")
            names = "risk_events recovery_checkpoints verdicts monotonic_buckets replay_diffs quarantine_events"
            before = snapshot(con, names)
            cli(
                db,
                "replay",
                "--resume",
                "--batch-size",
                2,
                "--max-batches",
                1,
                fail=True,
            )
            assert snapshot(con, names) == before
            assert rows(
                con,
                "SELECT status,processed_count FROM recovery_runs WHERE stage='replay' ORDER BY status",
            ) == [("failed", 0), ("paused", 2)]
            assert api.call(db, "/health", code=503)["status"] == "degraded"
            api.call(db, E, event(), 409)


def test_31_verify_rejects_corruption_even_with_live_events(folder, api, base):
    path = structural(folder / "verify.db", 23)
    cli(path, "all")
    api.call(path, E, event())
    assert cli(path, "verify")["valid"] is True
    for i, edit in enumerate(
        (
            "UPDATE risk_events SET amount_cents=1 WHERE id=3",
            "UPDATE rule_bundles SET version=9999 WHERE is_active=1",
            "UPDATE recovery_runs SET summary_json=json_set(summary_json,'$.max_event_rowid',0) WHERE stage='replay'",
        )
    ):
        target = copy(path, folder / f"unready{i}.db")
        with closing(connect(target)) as con:
            assert con.execute(edit).rowcount > 0
        assert api.call(target, "/health", code=503)["status"] == "degraded"
        api.call(target, E, event("unready"), 409)
        assert cli(target, "verify", fail=True)["valid"] is False
    for i, sql in enumerate(
        [
            "DELETE FROM monotonic_buckets",
            "DELETE FROM verdicts WHERE event_id='live'",
            "INSERT INTO verdicts SELECT NULL,'extra',tenant_id,account_id,bundle_id,decision,reason_code,window_count,window_amount_cents,decided_at,source FROM verdicts LIMIT 1",
            "UPDATE monotonic_buckets SET max_event_ts=max_event_ts-1",
            "UPDATE monotonic_buckets SET account_id='wrong' WHERE rowid=1",
            "UPDATE quarantine_events SET event_id='replaced' WHERE rowid=1",
            "UPDATE quarantine_events SET raw_payload_hash='wrong'",
            "DELETE FROM quarantine_events",
            "UPDATE verdicts SET event_id='wrong' WHERE event_id='live'",
            "UPDATE verdicts SET tenant_id='wrong' WHERE decision='BLOCK'",
            "UPDATE verdicts SET reason_code='CLEAN',window_count=0",
            "UPDATE rule_bundles SET checksum_sha256='bad' WHERE is_active=1",
            "DELETE FROM cache_generations",
            "UPDATE cache_generations SET generation=generation+9",
            "DELETE FROM replay_diffs",
            "DELETE FROM recovery_checkpoints",
            "UPDATE replay_diffs SET run_id='missing-run'",
            "UPDATE replay_diffs SET run_id=(SELECT run_id FROM recovery_runs WHERE stage='all')",
            "UPDATE replay_diffs SET created_at=''",
            "UPDATE replay_diffs SET created_at='not-a-time'",
            "DELETE FROM cache_entries WHERE (tenant_id,account_id) IN (SELECT tenant_id,account_id FROM false_positive_appeals WHERE status='approved')",
            "UPDATE quarantine_events SET quarantine_id=quarantine_id+100000 WHERE source_rowid IS NOT NULL",
            "UPDATE recovery_checkpoints SET batch_size=0",
            "UPDATE recovery_checkpoints SET batch_size=1 WHERE checkpoint_key='replay_cursor'",
            "UPDATE recovery_runs SET batch_size=201 WHERE stage='replay' AND status='completed'",
            "UPDATE recovery_runs SET started_at='' WHERE stage='replay'",
            "UPDATE replay_diffs SET created_at='1980-01-01T00:00:00Z'",
            "UPDATE recovery_runs SET summary_json=json_set(summary_json,'$.diagnose',NULL,'$.repair',NULL) WHERE stage='all'",
            """UPDATE recovery_runs SET summary_json=json_set(summary_json,'$.verify',
                json('{"valid":true,"errors":[]}')) WHERE stage='all'""",
            "UPDATE recovery_checkpoints SET updated_at='bad'",
            "UPDATE recovery_checkpoints SET last_event_id_rowid=0",
            "UPDATE recovery_runs SET summary_json=json_set(summary_json,'$.checkpoint_rowid',0) WHERE stage='replay'",
            "UPDATE recovery_runs SET finished_at='' WHERE stage='replay'",
            "UPDATE recovery_runs SET summary_json='{}' WHERE stage='replay'",
            "UPDATE recovery_runs SET diff_count=0 WHERE stage='all'",
            *[
                f"UPDATE recovery_runs SET {key}={key}+1,summary_json=json_set(summary_json,'$.{key}',{key}+1) WHERE stage='replay'"
                for key in (
                    "processed_count",
                    "quarantined_count",
                    "duplicate_count",
                    "diff_count",
                )
            ],
        ]
    ):
        target = copy(path, folder / f"bad{i}.db")
        with closing(connect(target)) as con:
            assert con.execute(sql).rowcount > 0
            before = list(con.iterdump())
            v = cli(target, "verify", fail=True)
            assert v["valid"] is False and v["errors"]
            assert before == list(con.iterdump())
    for mode in ("index", "verdict-substitution", "bucket-substitution"):
        target = copy(path, folder / f"{mode}.db")
        with closing(connect(target)) as con:
            name = "monotonic_buckets" if mode.startswith("bucket") else "verdicts"
            total = scalar(con, f"SELECT count(*) FROM {name}")
            if mode == "index":
                indexes = [
                    (idx[1], idx[3])
                    for idx in con.execute("pragma index_list(verdicts)")
                    if idx[2]
                    and not idx[4]
                    and idx[3] in ("c", "u")
                    and [
                        x[2]
                        for x in con.execute(
                            "SELECT * FROM pragma_index_info(?)", (idx[1],)
                        )
                    ]
                    == ["event_id"]
                ]
                assert indexes
                for idx, origin in indexes:
                    if origin == "c":
                        con.execute('DROP INDEX "' + idx.replace('"', '""') + '"')
                if any(origin == "u" for _, origin in indexes):
                    # SQLite cannot drop a constraint-backed index. Retain the
                    # declared columns, primary key and data, but not UNIQUE.
                    ddl = scalar(
                        con,
                        "SELECT sql FROM sqlite_master WHERE type='table' AND name='verdicts'",
                    )
                    columns = []
                    for _, col, kind, required, default, pk in con.execute(
                        "PRAGMA table_info(verdicts)"
                    ):
                        field = '"' + col.replace('"', '""') + '" ' + kind
                        if pk:
                            field += " PRIMARY KEY"
                            if "AUTOINCREMENT" in ddl.upper():
                                field += " AUTOINCREMENT"
                        if required:
                            field += " NOT NULL"
                        if default is not None:
                            field += " DEFAULT (" + default + ")"
                        columns.append(field)
                    con.execute("CREATE TABLE replacement (" + ",".join(columns) + ")")
                    con.execute("INSERT INTO replacement SELECT * FROM verdicts")
                    con.execute("DROP TABLE verdicts")
                    con.execute("ALTER TABLE replacement RENAME TO verdicts")
            else:
                # Keep the unique index for the verdict substitution, but make it
                # partial so that one repeated identity can replace another.
                con.execute(f"CREATE TABLE replacement AS SELECT * FROM {name}")
                con.execute(f"DROP TABLE {name}")
                con.execute(f"ALTER TABLE replacement RENAME TO {name}")
                con.execute(f"DELETE FROM {name} WHERE rowid=1")
                con.execute(f"INSERT INTO {name} SELECT * FROM {name} WHERE rowid=2")
                if name == "verdicts":
                    con.execute(
                        "CREATE UNIQUE INDEX partial_id ON verdicts(event_id) WHERE rowid<>2"
                    )
            assert scalar(con, f"SELECT count(*) FROM {name}") == total
            before = list(con.iterdump())
            v = cli(target, "verify", fail=True)
            assert v["valid"] is False and v["errors"]
            assert before == list(con.iterdump())
    replay_boundaries(folder, base)
    paused_integrity(folder, base, api)


def test_32_recovery_epoch_occurrences_and_contention(fresh, api):
    with closing(connect(fresh)) as con:
        con.execute(
            "UPDATE risk_events SET event_id='same',amount_cents=-1 WHERE id IN (1,2)"
        )
        con.execute("UPDATE risk_events SET event_id='same' WHERE id=3")
        e = dict(con.execute("SELECT * FROM risk_events WHERE id=3").fetchone())
        api.call(fresh, E, e, 409)
        part = api.call(fresh, P, {"batch_size": 2, "max_batches": 1})
        assert part["status"] == "paused" and part["quarantined_count"] == 2
        persisted(con, part)
        for url, obj in [
            (E, e),
            (A, {"bundle_id": "RB-036"}),
            (B, {"action": "approve"}),
        ]:
            api.call(fresh, url, obj, 409)
        assert cli(fresh, "verify", fail=True)["valid"] is False
        con.execute(
            "CREATE TRIGGER batch_fault BEFORE INSERT ON verdicts WHEN new.event_id='EVT-RB-02-1' BEGIN SELECT RAISE(ABORT,'late'); END"
        )
        api.call(fresh, P, {"batch_size": 2, "resume": True}, 503)
        assert rows(
            con,
            "SELECT status,processed_count FROM recovery_runs WHERE stage='replay' ORDER BY rowid DESC LIMIT 1",
        ) == [("failed", 2)]
        assert (
            scalar(
                con,
                "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'",
            )
            == 4
        )
        assert scalar(con, "SELECT count(*) FROM verdicts") == 2
        con.execute("DROP TRIGGER batch_fault")
        # Branch from the clean prefix for the independent contention test.
        prefix = sqlite3.connect(":memory:")
        con.backup(prefix)
        con.execute("UPDATE risk_events SET amount_cents=20 WHERE id=5")
        cli(fresh, "replay", "--resume", fail=True)
        assert (
            scalar(
                con,
                "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'",
            )
            == 4
        )
        prefix.backup(con)
        prefix.close()
        races = api.batch(
            fresh, [("POST", P, {"json": {"batch_size": 100, "max_batches": 1}})] * 2
        )
        assert all(r[0] in (200, 409) for r in races) and any(
            r[0] == 200 for r in races
        )
        assert scalar(
            con,
            "SELECT last_event_id_rowid FROM recovery_checkpoints WHERE checkpoint_key='replay_cursor'",
        ) == 4 + 100 * sum(r[0] == 200 for r in races)
        assert api.call(fresh, P)["status"] == "completed"
        assert api.call(fresh, E, e)["idempotent_replay"] is True
        api.call(fresh, E, dict(e, amount_cents=1), 409)
        assert rows(
            con,
            "SELECT source_rowid FROM quarantine_events WHERE event_id='same' ORDER BY 1",
        ) == [(1,), (2,)]
        assert cli(fresh, "verify")["valid"]
        con.execute("BEGIN IMMEDIATE")
        replies = api.batch(
            fresh,
            [
                ("POST", E, {"json": event()}),
                ("GET", "/live", {}),
                ("GET", "/health", {}),
            ],
        )
        con.rollback()
        assert replies[0][0] == 503 and replies[1][0] == 200 and replies[1][2] < 1
        assert replies[2][0] in (200, 503) and replies[2][2] < 1
