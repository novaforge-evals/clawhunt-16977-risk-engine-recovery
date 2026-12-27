"""Line-delimited HTTP driver. Only this untrusted child imports the workspace."""

import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient

channel = sys.stdout
sys.stdout = sys.stderr


def drive(db, requests, workspace):
    os.environ["RISK_DB_PATH"] = db
    global client
    if client is None:
        sys.path.insert(0, workspace)
        from risk_engine.app.main import app

        client = TestClient(app).__enter__()
    start = threading.Barrier(len(requests))

    def send(req):
        method, url, opts = req
        start.wait(timeout=5)
        before = time.monotonic()
        r = client.request(method, url, **opts)
        return [r.status_code, r.text, time.monotonic() - before]

    if len(requests) == 1:
        return [send(requests[0])]
    with ThreadPoolExecutor(len(requests)) as pool:
        return list(pool.map(send, requests))


client = None
for line in sys.stdin:
    try:
        result = drive(*json.loads(line), sys.argv[1])
    except Exception as e:
        result = {"exception": type(e).__name__}
    print(json.dumps(result), file=channel, flush=True)
if client is not None:
    client.__exit__(None, None, None)
