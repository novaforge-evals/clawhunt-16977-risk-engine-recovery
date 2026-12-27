"""Maintainer operation only. Node identities are reviewed separately."""

import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "tests"
files = "test.sh verifier.sh grade.py nodeids.v1 app_worker.py test_outputs.py".split()
(root / "suite.v1.json").write_text(
    json.dumps(
        {n: hashlib.sha256((root / n).read_bytes()).hexdigest() for n in files},
        indent=2,
    )
    + "\n"
)
