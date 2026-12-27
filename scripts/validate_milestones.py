"""Validate milestone Mermaid DAG acyclicity (Kahn topological sort) and run_metrics.jsonl schema."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta
import json
import re
from collections import deque
from pathlib import Path

EDGE_RE = re.compile(r"^\s*([A-Za-z0-9_]+)(?:\[.*?\])?\s*-->\s*([A-Za-z0-9_]+)")


def validate(mdir: Path) -> dict:
    dag_txt = (mdir / "dependency_graph.mmd").read_text(encoding="utf-8")
    edges: list[tuple[str, str]] = []
    nodes: set[str] = set()
    for ln in dag_txt.splitlines():
        m = EDGE_RE.match(ln)
        if m:
            u, v = m.group(1), m.group(2)
            edges.append((u, v))
            nodes.update((u, v))
    adj: dict[str, list[str]] = {n: [] for n in nodes}
    indeg: dict[str, int] = {n: 0 for n in nodes}
    for u, v in edges:
        adj[u].append(v)
        indeg[v] += 1
    q = deque(sorted(n for n, d in indeg.items() if d == 0))
    order: list[str] = []
    while q:
        u = q.popleft()
        order.append(u)
        for v in sorted(adj[u]):
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)
    assert len(order) == len(nodes) and len(nodes) > 0, "DAG cycle or empty graph!"

    cps = sorted(p.name for p in (mdir / "checkpoints").glob("check_m*.py"))
    assert len(cps) == 5, f"Expected 5 checkpoints, got {cps}"

    metrics_path = mdir / "run_metrics.jsonl"
    metrics = [
        json.loads(ln)
        for ln in metrics_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(metrics) == 5
    ids = [f"M{i}" for i in range(1, 6)]
    assert [rec["milestone"] for rec in metrics] == ids
    assert [n for n in order if re.fullmatch(r"M[0-9]+", n)] == ids
    assert cps == [f"check_m{i}.py" for i in range(1, 6)]
    for a, b in zip(["S0"] + ids, ids):
        reached = {a}
        for v in order:
            if v in reached:
                reached.update(adj[v])
        assert b in reached
    last = None
    for rec, cp in zip(metrics, cps, strict=True):
        assert rec["checkpoint"] == cp
        start, end = (
            datetime.fromisoformat(rec[k])
            for k in ("started_at_utc", "finished_at_utc")
        )
        assert start.utcoffset() == end.utcoffset() == timedelta(0)
        assert end > start and (last is None or start >= last)
        assert type(rec["duration_sec"]) in (float, int) and rec["duration_sec"] > 0
        assert abs((end - start).total_seconds() - rec["duration_sec"]) < 0.01
        assert 0 <= rec["wait_sec"] <= rec["duration_sec"]
        last = end
        for req in (
            "milestone",
            "started_at_utc",
            "finished_at_utc",
            "duration_sec",
            "wait_sec",
            "tokens",
            "exit_code",
            "status",
        ):
            assert req in rec, f"Missing metric key {req}"
        assert rec["status"] == "PASSED" and rec["exit_code"] == 0

    return {
        "valid": True,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "dag_nodes": sorted(nodes),
        "topological_order": order,
        "edges": [list(e) for e in edges],
        "checkpoints": cps,
        "metric_records": len(metrics),
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--dir", required=True)
    p.add_argument("--out", default="")
    a = p.parse_args()
    res = validate(Path(a.dir))
    txt = json.dumps(res, ensure_ascii=False, indent=2)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(txt + "\n", encoding="utf-8")
    print(txt)


if __name__ == "__main__":
    main()
