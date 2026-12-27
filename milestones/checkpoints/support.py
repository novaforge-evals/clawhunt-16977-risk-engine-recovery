"""Reuse the independent observer, never the submitted Python implementation."""

import os, sys
from pathlib import Path
from contextlib import closing
import tempfile

ws, db = map(Path, sys.argv[1:3])
os.environ["RISK_TARGET_WORKSPACE"] = str(ws.resolve())
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import test_outputs as t


def compare_default():
    with tempfile.TemporaryDirectory() as td:
        source = Path(td) / "legacy.db"
        t._load_seed_mod().generate_seed(source, 20261227)
        with closing(t.connect(source)) as original, closing(t.connect(db)) as c:
            t.schema(c)
            assert t.protected(original) == t.protected(c)
            t.compare(c, t.model(original))
