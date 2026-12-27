"""Isolated pytest entry point. Record exception *types* and all three phases."""

import json
from pathlib import Path
import sys
import pytest

HERE = Path(__file__).resolve().parent


class Outcomes:
    def __init__(self):
        self.collected = []
        self.events = []

    def pytest_collection_finish(self, session):
        self.collected = [item.nodeid for item in session.items]

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        rep = (yield).get_result()
        detail = ""
        if call.excinfo:
            detail = (
                str(call.excinfo.value)
                .split(" +  where ")[0]
                .replace(sys.executable, "python")
                .replace(str(HERE), "<tests>")[:300]
            )
        self.events.append(
            dict(
                nodeid=item.nodeid,
                phase=rep.when,
                status=rep.outcome,
                exception=call.excinfo.typename if call.excinfo else None,
                assertion=bool(call.excinfo and call.excinfo.type is AssertionError),
                line=call.excinfo.traceback[-1].lineno + 1 if call.excinfo else None,
                detail=detail,
            )
        )


def grade(path, subset):
    ids = (HERE / "nodeids.v1").read_text().splitlines()
    if not ids or len(ids) != len(set(ids)) or not set(subset) <= set(ids):
        raise ValueError("bad test manifest")
    expected = subset or ids
    recorder = Outcomes()
    rc = pytest.main(
        [
            "--noconftest",
            "-c",
            "/dev/null",
            "--rootdir",
            str(HERE),
            "-p",
            "no:cacheprovider",
            "--import-mode=importlib",
            "--tb=short",
            "-q",
            *(str(HERE / s) for s in (subset or ["test_outputs.py"])),
        ],
        plugins=[recorder],
    )
    phases = [(e["nodeid"], e["phase"]) for e in recorder.events]
    exact = recorder.collected == expected and phases == [
        (i, p) for i in expected for p in ("setup", "call", "teardown")
    ]
    ok = not rc and exact and all(e["status"] == "passed" for e in recorder.events)
    path.write_text(
        json.dumps(dict(rc=int(rc), exact=exact, events=recorder.events, ok=ok))
    )
    return 0 if ok else int(rc) or 1


if __name__ == "__main__":
    raise SystemExit(grade(Path(sys.argv[1]), sys.argv[2:]))
