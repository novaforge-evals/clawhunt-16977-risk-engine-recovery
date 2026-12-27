from support import db, t, closing, tempfile, Path

with tempfile.TemporaryDirectory() as td, closing(t.Driver()) as driver:

    def check(fn):
        # Exercise each lifecycle on a snapshot of the actual M3 output.
        path = t.copy(db, Path(td) / (fn.__name__ + ".db"))
        fresh_path = Path(td) / (fn.__name__ + "_fresh.db")
        t._load_seed_mod().generate_seed(fresh_path, 20261227)
        with closing(t.connect(path)) as con:
            args = dict(
                db=path,
                c=con,
                fresh=fresh_path,
                api=driver,
                call=lambda *a, **kw: driver.call(path, *a, **kw),
            )
            fn(
                **{
                    k: args[k]
                    for k in fn.__code__.co_varnames[: fn.__code__.co_argcount]
                }
            )

    assert driver.call(db, "/health")["status"] == "ok"
    for fn in (
        t.test_12_corrupted_bundle_rb033_rejected_without_mutation,
        t.test_14_atomic_activate_rb036_and_rollback_to_rb035,
        t.test_18_resolve_pending_appeal_bumps_generation_and_clears_block,
        t.test_21_online_idempotency_replay_and_409_conflict,
        t.test_22_concurrent_http_idempotency_single_bucket_increment,
        t.test_26_diagnose_endpoint_recursively_redacts_pii,
        t.test_27_export_replay_diff_json_and_csv_formula_neutralized,
    ):
        check(fn)
print("M4 PASSED")
