from support import db, t, closing


def approved_cache(c):
    return t.rows(
        c,
        """SELECT e.tenant_id,e.account_id,e.decision,e.generation FROM cache_entries e
        WHERE EXISTS (SELECT 1 FROM false_positive_appeals a
        WHERE a.status='approved' AND a.tenant_id=e.tenant_id AND a.account_id=e.account_id)""",
    )


with closing(t.connect(db)) as c:
    initial = t.scalar(
        c, "SELECT coalesce((SELECT generation FROM cache_generations WHERE scope='global'),0)"
    )
    stale = {
        (tenant, account)
        for tenant, account, decision, generation in approved_cache(c)
        if decision == "BLOCK" or generation != initial
    }
    assert len(stale) == 18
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
    approved = approved_cache(c)
    current = t.gen(c)
    assert stale <= {(tenant, account) for tenant, account, _, _ in approved}
    assert all(d == "ALLOW" and g == current for _, _, d, g in approved)
print("M2 PASSED")
