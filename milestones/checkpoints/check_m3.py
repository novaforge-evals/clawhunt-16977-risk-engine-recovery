from support import db, t, closing, compare_default

with closing(t.connect(db)) as c:
    for target, limit in [(500, 2), (750, 1), (2800, 20)]:
        stats = t.cli(
            db, "replay", "--resume", "--batch-size", 250, "--max-batches", limit
        )
        t.persisted(c, stats)
        assert stats["checkpoint_rowid"] == target
        assert stats["status"] == ("completed" if target == 2800 else "paused")
        if target == 750:
            assert stats["processed_count"] == 250
    assert t.rows(
        c,
        "SELECT sum(processed_count),sum(duplicate_count),sum(quarantined_count),sum(diff_count) FROM recovery_runs WHERE stage='replay'",
    ) == [(2695, 80, 25, 848)]
compare_default()
print("M3 PASSED")
