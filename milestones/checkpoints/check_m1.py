from support import db, t, closing

with closing(t.connect(db)) as c:
    before = list(c.iterdump())
    sources = t.protected(c)
    diag = t.cli(db, "diagnose")
    assert diag["split_brain_detected"] and diag["active_bundles"] == [
        "RB-034",
        "RB-035",
    ]
    assert [
        diag[k]
        for k in (
            "rollback_reset_count",
            "stale_cache_count",
            "malformed_events_count",
            "duplicate_event_ids_count",
        )
    ] == [12, 18, 25, 80]
    assert list(c.iterdump()) == before
    t.cli(db, "init")
    t.schema(c, initialized=True)
    assert t.protected(c) == sources
print("M1 PASSED")
