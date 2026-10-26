"""Repeatable before/after benchmark of the web application (same machine, same data).

    venv\\Scripts\\python -m training.benchmark new
    venv\\Scripts\\python -m training.benchmark old --old-path <dir containing old_backend/>

"old" runs the original pre-upgrade backend (copied from the git checkpoint into
a scratch folder, with its history redirected to a scratch copy) so the real
history file is never modified. Results are written to
results/evaluation/benchmark_<mode>.json
"""

import argparse
import ctypes
import json
import os
import shutil
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

import numpy as np

from training.common import EVAL_DIR, now_iso, save_json


def working_set_mb():
    """Current process working set (Windows); None elsewhere."""
    if os.name != "nt":
        return None

    class PMC(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
    pmc = PMC()
    pmc.cb = ctypes.sizeof(PMC)
    k32, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
    psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
    return pmc.WorkingSetSize / 1e6


def timed(client, method, url, n, **kw):
    out = []
    for _ in range(n):
        t0 = time.perf_counter()
        r = getattr(client, method)(url, **kw)
        out.append((time.perf_counter() - t0) * 1000)
        assert r.status_code == 200, (url, r.status_code, r.get_data(as_text=True)[:200])
    arr = np.array(out[2:]) if n > 4 else np.array(out)  # drop warm-up
    return {"n": len(arr), "median_ms": float(np.median(arr)), "p95_ms": float(np.percentile(arr, 95)),
            "mean_ms": float(arr.mean())}


def run_new(n):
    tmp = Path(tempfile.mkdtemp())
    mem0 = working_set_mb()
    t0 = time.perf_counter()
    from backend.app import create_app
    app = create_app({"DATABASE_PATH": tmp / "bench.db", "LEGACY_HISTORY_FILE": None,
                      "LOG_DIR": tmp / "logs"})
    init_s = time.perf_counter() - t0
    c = app.test_client()
    res = {"mode": "new", "app_init_seconds": init_s, "memory_before_mb": mem0,
           "memory_after_init_mb": working_set_mb()}
    post = dict(json={}, headers={"X-Requested-With": "fetch"})
    res["detect_replay"] = timed(c, "post", "/api/detect-real", n, **post)
    res["dashboard_api_small_history"] = timed(c, "get", "/api/overview", n)
    storage = app.extensions["mlids"]["storage"]
    storage.add_detections([{"source": "api", "prediction": "BENIGN", "severity": "info",
                             "confidence": 0.9}] * 5000, "critical")
    res["dashboard_api_5k_history"] = timed(c, "get", "/api/overview", n)
    res["history_page_5k_history"] = timed(c, "get", "/api/detections?page=1&page_size=25", n)
    res["detect_replay_5k_history"] = timed(c, "post", "/api/detect-real", n, **post)
    res["dashboard_page_html"] = timed(c, "get", "/", n)
    res["memory_end_mb"] = working_set_mb()
    shutil.rmtree(tmp, ignore_errors=True)
    return res


def run_old(n, old_path):
    old_path = Path(old_path)
    sys.path.insert(0, str(old_path))
    history = old_path / "bench_history.json"
    shutil.copy(old_path / "history_copy.json", history)
    mem0 = working_set_mb()
    t0 = time.perf_counter()
    import old_backend.app as old  # loads both models at import time
    init_s = time.perf_counter() - t0
    old.HISTORY_FILE = history
    c = old.app.test_client()
    res = {"mode": "old", "app_init_seconds": init_s, "memory_before_mb": mem0,
           "memory_after_init_mb": working_set_mb()}
    res["detect_replay"] = timed(c, "get", "/api/detect-real", n)
    res["dashboard_api_small_history"] = timed(c, "get", "/api/analytics", n)
    with open(history, encoding="utf-8") as fh:
        data = json.load(fh)
    base = data[0] if data else {"prediction": "BENIGN", "attack_type": "None", "confidence": 0.9,
                                 "risk": "LOW", "status": "ALLOWED", "timestamp": "2026-08-26 19:26:12"}
    data += [{**base, "id": 10_000 + i} for i in range(5000)]
    with open(history, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4)
    res["dashboard_api_5k_history"] = timed(c, "get", "/api/analytics", n)
    res["history_page_5k_history"] = timed(c, "get", "/api/history", n)
    res["detect_replay_5k_history"] = timed(c, "get", "/api/detect-real", n)
    res["dashboard_page_html"] = timed(c, "get", "/", n)
    res["memory_end_mb"] = working_set_mb()
    history.unlink()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["new", "old"])
    ap.add_argument("--old-path")
    ap.add_argument("-n", type=int, default=22)
    a = ap.parse_args()
    import logging
    logging.disable(logging.WARNING)
    res = run_new(a.n) if a.mode == "new" else run_old(a.n, a.old_path)
    res["generated_at"] = now_iso()
    save_json(res, EVAL_DIR / f"benchmark_{a.mode}.json")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
