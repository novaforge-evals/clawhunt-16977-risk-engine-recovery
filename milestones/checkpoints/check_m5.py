from support import db, t, tempfile, Path, compare_default

compare_default()
ver = t.cli(db, "verify")
assert (
    ver["valid"] is True
    and ver["errors"] == []
    and ver["rollback_accounts_checked"] == 12
)
with tempfile.TemporaryDirectory() as td:
    t.test_30_random_entropy_seed_mini_db_generalization(Path(td), None)
print("M5 PASSED")
