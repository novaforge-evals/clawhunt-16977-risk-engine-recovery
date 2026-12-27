from support import db, t, closing

with closing(t.connect(db)) as c:
    names = "rule_bundles bundle_activations cache_entries cache_generations verdicts audit_events"
    before = t.snapshot(c, names)
    c.execute(
        "CREATE TRIGGER fail_repair BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'abort repair'); END"
    )
    try:
        t.cli(db, "repair", fail=True)
        assert t.snapshot(c, names) == before
    finally:
        c.execute("DROP TRIGGER fail_repair")
    assert t.cli(db, "repair")["stale_cache_cleared"] == 18
    t.schema(c)
    bid, raw, h = t.rows(
        c,
        "SELECT bundle_id,rules_json,checksum_sha256 FROM rule_bundles WHERE is_active=1",
    )[0]
    assert bid == "RB-035" and t.sha(raw) == h
    assert t.rows(
        c, "SELECT bundle_id,previous_bundle_id,checksum_sha256 FROM bundle_activations"
    ) == [(bid, None, h)]
    approved = t.rows(
        c,
        """SELECT e.decision,e.generation FROM cache_entries e
        WHERE EXISTS (SELECT 1 FROM false_positive_appeals a
        WHERE a.status='approved' AND a.tenant_id=e.tenant_id AND a.account_id=e.account_id)""",
    )
    expected = ("ALLOW", t.gen(c))
    assert all(row == expected for row in approved)
    assert approved.count(expected) >= 18
print("M2 PASSED")
